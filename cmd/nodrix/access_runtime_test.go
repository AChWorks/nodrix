package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRestoreDoesNotReactivateRemoteAccess(t *testing.T) {
	dir := t.TempDir()
	m := recoveryRuntimeMaterial(t, dir, "access-fixture", "postgres:///fixture")
	var raw map[string]any
	if err := json.Unmarshal(m.Config, &raw); err != nil {
		t.Fatal(err)
	}
	raw["remote_access"] = remoteAccessConfig{Enabled: true, Listen: "127.0.0.1:0", Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem")}
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := prepareControllerRestoreConfig(b, dir, controllerRestoreBinding{DSN: "postgres:///replacement", Socket: filepath.Join(dir, "replacement.sock"), Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := decodeControllerRuntimeConfig(restored)
	if err != nil || c.RemoteAccess != nil {
		t.Fatal("archived access listener reactivated", err)
	}
}

func TestNativeAccessRuntime(t *testing.T) {
	root, bin := os.Getenv("NODRIX_OPS_FIXTURE"), os.Getenv("NODRIX_OPS_BIN")
	if root == "" || bin == "" {
		t.Skip("requires private runtime fixture and selected executable")
	}
	if !filepath.IsAbs(root) || !strings.HasPrefix(filepath.Base(root), "nodrix-ops-") || bin != filepath.Join(root, "nodrix") {
		t.Fatal("select private fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := filepath.Join(root, "access-runtime")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"host": {filepath.Join(root, "sock")}, "sslmode": {"disable"}}
	m := recoveryRuntimeMaterial(t, dir, "access-runtime", "postgresql://fixture_app@/nodrix_access_runtime?"+q.Encode())
	var raw map[string]any
	if err := json.Unmarshal(m.Config, &raw); err != nil {
		t.Fatal(err)
	}
	raw["remote_access"] = remoteAccessConfig{Enabled: true, Listen: "127.0.0.1:0", Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem")}
	m.Config, _ = json.Marshal(raw)
	sourcePath := installRecoveryRuntimeMaterial(t, dir, m)
	prepared, err := prepareLocalConfiguration(ctx, "controller", "controller", m.Config, filepath.Join(dir, "prepared-config"))
	if err != nil || prepared.Prerequisites == nil || prepared.Prerequisites.Database == nil || prepared.Prerequisites.Database.State != "no_non_system_relations_observed" {
		t.Fatal("private configuration preparation and read-only database observation failed", err)
	}
	configPath := prepared.Path
	if configPath == sourcePath {
		t.Fatal("preparation overwrote source")
	}
	t.Log("PREPARED_CONTROLLER_CONFIG_PASS actual PostgreSQL read-only empty database observation and private configuration publication")
	logPath := filepath.Join(dir, "runtime.log")
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	run := exec.CommandContext(ctx, bin, "controller", "-config", configPath)
	run.Stdout, run.Stderr = log, log
	if err = run.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := run.Process.Signal(os.Interrupt); err == nil {
			_ = run.Wait()
		} else {
			_ = run.Wait()
		}
	}()
	endpoint := ""
	for ctx.Err() == nil {
		b, e := os.ReadFile(logPath)
		if e != nil {
			t.Fatal(e)
		}
		for _, line := range bytes.Split(b, []byte("\n")) {
			var v struct {
				Message string `json:"msg"`
				Address string `json:"address"`
			}
			if json.Unmarshal(line, &v) == nil && v.Message == "delegated HTTPS access ready" {
				endpoint = v.Address
			}
		}
		if endpoint != "" {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(30 * time.Millisecond):
		}
	}
	if endpoint == "" {
		t.Fatal("configured listener not ready")
	}
	socket := filepath.Join(dir, "controller.sock")
	selection := filepath.Join(dir, "selection.json")
	if err = os.WriteFile(selection, []byte(`{"id":"runtime-client","grants":[{"operation":"nodes","node":"*","resource":"*"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "prepared")
	cmd := exec.CommandContext(ctx, bin, "access", "-selection", selection, "-output", dest, "issue")
	if _, err = cmd.Output(); err != nil {
		t.Fatal("actual executable preparation", err)
	}
	change, err := os.ReadFile(filepath.Join(dest, "change.json"))
	if err != nil {
		t.Fatal(err)
	}
	cmd = exec.CommandContext(ctx, bin, "ops", "-socket", socket, "access-save")
	cmd.Stdin = bytes.NewReader(change)
	if _, err = cmd.Output(); err != nil {
		t.Fatal("actual executable owner admission", err)
	}
	token, err := os.ReadFile(filepath.Join(dest, "token"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(m.Certificate) {
		t.Fatal("fixture CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+endpoint+"/v1/api/nodes", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || !bytes.Contains(b, []byte(`"outcome":"completed"`)) {
		t.Fatal("runtime request failed", resp.StatusCode, err)
	}
	t.Log("DELEGATED_RUNTIME_PASS actual controller executable, optional TLS listener, protected access preparation and owner Unix CLI admission, verified CA HTTPS")
}
