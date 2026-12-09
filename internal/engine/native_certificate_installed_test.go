//go:build linux

package engine_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Exit the isolated executor after actual native application or after
// actual retirement, before the final durable receipt can be committed.
type crashCertificateBackhaul struct {
	engine.Backhaul
	phase string
}

// Preserve the fault injection when the Journal selects a retained artifact.
func (a crashCertificateBackhaul) SelectNative(v protocol.Resource, s engine.NativeArtifactSelection) (engine.NativeVersionAdapter, error) {
	selected, err := a.Backhaul.SelectNative(v, s)
	if err != nil {
		return nil, err
	}
	a.Backhaul = selected.(engine.Backhaul)
	return a, nil
}

func (a crashCertificateBackhaul) ApplyCertificateApplication(ctx context.Context, from, to protocol.Resource, p engine.NativeCertificatePlan, target, recovery bool) error {
	if e := a.Backhaul.ApplyCertificateApplication(ctx, from, to, p, target, recovery); e != nil {
		return e
	}
	if a.phase == "apply" {
		os.Exit(73)
	}
	return nil
}
func (a crashCertificateBackhaul) FinalizeCertificateApplication(ctx context.Context, from, to protocol.Resource, p engine.NativeCertificatePlan, target, recoverActivation bool) (engine.InstanceObservation, error) {
	o, e := a.Backhaul.FinalizeCertificateApplication(ctx, from, to, p, target, recoverActivation)
	if e == nil && a.phase == "finalize-drift" {
		if !target {
			return o, errors.New("expected selected target")
		}
		if e = a.Backhaul.ChangeInstance(ctx, to, "stop", o); e != nil {
			return o, e
		}
		os.Exit(73)
	}
	if e == nil && a.phase == "finalize" {
		os.Exit(73)
	}
	return o, e
}

type crashCertificateFRP struct {
	engine.FRP
	phase string
}

// Preserve the fault injection when the Journal selects a retained artifact.
func (a crashCertificateFRP) SelectNative(v protocol.Resource, s engine.NativeArtifactSelection) (engine.NativeVersionAdapter, error) {
	selected, err := a.FRP.SelectNative(v, s)
	if err != nil {
		return nil, err
	}
	a.FRP = selected.(engine.FRP)
	return a, nil
}

func (a crashCertificateFRP) ApplyCertificateApplication(ctx context.Context, from, to protocol.Resource, p engine.NativeCertificatePlan, target, recovery bool) error {
	if e := a.FRP.ApplyCertificateApplication(ctx, from, to, p, target, recovery); e != nil {
		return e
	}
	if a.phase == "apply" {
		os.Exit(73)
	}
	return nil
}
func (a crashCertificateFRP) FinalizeCertificateApplication(ctx context.Context, from, to protocol.Resource, p engine.NativeCertificatePlan, target, recoverActivation bool) (engine.InstanceObservation, error) {
	o, e := a.FRP.FinalizeCertificateApplication(ctx, from, to, p, target, recoverActivation)
	if e == nil && a.phase == "finalize" {
		os.Exit(73)
	}
	return o, e
}

type installedCertificateCrash struct {
	Path, Phase string
	Backhaul    engine.Backhaul
	FRP         engine.FRP
	Command     protocol.Command
}

func TestInstalledCertificateCrashHelper(t *testing.T) {
	raw := os.Getenv("NODRIX_TEST_CERTIFICATE_CRASH")
	if raw == "" {
		t.Skip("isolated installed executor subprocess")
	}
	if os.Geteuid() != 0 || os.Getenv("NODRIX_TEST_CERTIFICATE_SYSTEMD") != "1" {
		t.Fatal("requires selected fixture")
	}
	var f installedCertificateCrash
	if e := json.Unmarshal([]byte(raw), &f); e != nil {
		t.Fatal(e)
	}
	if filepath.Dir(f.Path) != "" && !strings.HasPrefix(filepath.Base(filepath.Dir(f.Path)), "nodrix-cert-fixture-") {
		t.Fatal("unselected journal")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	registry := engine.Registry{"backhaul": crashCertificateBackhaul{f.Backhaul, f.Phase}, "frp": crashCertificateFRP{f.FRP, f.Phase}}
	j, e := agent.Open(ctx, f.Path, "node-a", "epoch-a", registry)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	_, e = j.Execute(ctx, f.Command, "remote", nil)
	t.Fatal("expected native effect then executor interruption", e)
}

type installedCertificateMaterial struct {
	cert, key  []byte
	generation string
	leaf       *x509.Certificate
}

func TestInstalledManagedCertificateApplication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	registry, root, credentials, store := engine.InstalledCertificateRuntimeForTest(t, ctx)
	path := filepath.Join(root, "journal.db")
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	pub, private, e := ed25519.GenerateKey(rand.Reader)
	must(e)
	now := time.Now()
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "isolated native rotation fixture CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, e := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, pub, private)
	must(e)
	ca, e := x509.ParseCertificate(caDER)
	must(e)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	must(os.WriteFile(filepath.Join(credentials, "fixture-ca"), caPEM, 0600))
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	makeLeaf := func(serial int64) installedCertificateMaterial {
		t.Helper()
		public, key, e := ed25519.GenerateKey(rand.Reader)
		must(e)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "frp.test.invalid"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), DNSNames: []string{"localhost", "frp.test.invalid"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
		der, e := x509.CreateCertificate(rand.Reader, leaf, ca, public, private)
		must(e)
		pk, e := x509.MarshalPKCS8PrivateKey(key)
		must(e)
		defer clear(pk)
		m := installedCertificateMaterial{cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})}
		m.leaf, e = x509.ParseCertificate(der)
		must(e)
		m.generation, e = certificates.PairGeneration(m.cert, m.key)
		must(e)
		t.Cleanup(func() { clear(m.key) })
		return m
	}
	old, next, third := makeLeaf(2), makeLeaf(3), makeLeaf(4)
	// Start with legacy flat material and no archived old generation.
	must(os.WriteFile(filepath.Join(credentials, "legacy-cert"), old.cert, 0600))
	must(os.WriteFile(filepath.Join(credentials, "legacy-key"), old.key, 0600))
	for _, m := range []installedCertificateMaterial{next, third} {
		p, e := certificates.Publish(ctx, store, m.cert, m.key, []string{"localhost", "frp.test.invalid"})
		must(e)
		if p.Generation != m.generation {
			t.Fatal("generation identity changed")
		}
	}
	open := func() *agent.Journal {
		t.Helper()
		j, e := agent.Open(ctx, path, "node-a", "epoch-a", registry)
		must(e)
		return j
	}
	j := open()
	t.Cleanup(func() { j.Close() })
	counter := 0
	command := func(action string, v protocol.Resource) protocol.Command {
		counter++
		c := protocol.Command{ID: fmtID(counter), Node: "node-a", Epoch: "epoch-a", Actor: "fixture", Action: action, Resource: v}
		c.Version = c.WireVersion()
		return c
	}
	run := func(c protocol.Command, state string) protocol.Receipt {
		t.Helper()
		step, cancel := context.WithTimeout(ctx, 35*time.Second)
		defer cancel()
		r, e := j.Execute(step, c, "remote", nil)
		if e != nil || r.State != state || r.ValidateFor(c, "remote") != nil {
			t.Fatalf("%s %s wanted %s: %+v %v", c.Action, c.ID, state, r, e)
		}
		return r
	}
	inspect := func(v protocol.Resource) (protocol.Command, protocol.Receipt) {
		t.Helper()
		c := command("inspect", v)
		c.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		c.Version = c.WireVersion()
		return c, run(c, "verified")
	}
	lifecycle := func(v protocol.Resource, action string) protocol.Receipt {
		t.Helper()
		c, r := inspect(v)
		o, e := protocol.InstanceActionFromInspection(c, r, command(action, v).ID, action)
		must(e)
		return run(o, "verified")
	}
	prepare := func(v protocol.Resource, g string) protocol.Command {
		t.Helper()
		c, r := inspect(v)
		o, e := protocol.CertificateActionFromInspection(c, r, command(protocol.CertificateApplyAction, v).ID, g)
		must(e)
		return o
	}
	binding := func(v protocol.Resource) engine.NativeVersionBinding {
		t.Helper()
		a := registry[v.Engine].(engine.NativeVersionAdapter)
		b, e := a.NativeBinding(v)
		must(e)
		return b
	}
	pid := func(v protocol.Resource) string {
		t.Helper()
		b := binding(v)
		raw, e := exec.CommandContext(ctx, "systemctl", "show", "--property=MainPID", "--value", b.Unit).Output()
		must(e)
		return strings.TrimSpace(string(raw))
	}
	checkSpec := func(v protocol.Resource, activation string) {
		t.Helper()
		s, e := j.Status(ctx, v.Key())
		must(e)
		raw, _ := json.Marshal(s["spec"])
		want, _ := json.Marshal(v)
		if !bytes.Equal(raw, want) || s["pending"] != "" || s["desired_lifecycle"] != activation {
			t.Fatal("exact managed spec/activation not retained", s)
		}
		o, e := registry[v.Engine].(engine.InstanceLifecycleAdapter).ObserveInstance(ctx, v)
		if e != nil || !o.Owned || o.State != activation {
			t.Fatal("native activation differs", o, e)
		}
		entries, e := os.ReadDir(filepath.Dir(binding(v).Directory))
		must(e)
		for _, entry := range entries {
			if strings.Contains(entry.Name(), ".replacement-") {
				t.Fatal("inactive native snapshot not retired", entry.Name())
			}
		}
	}
	checkTLS := func(v protocol.Resource, m installedCertificateMaterial) {
		t.Helper()
		endpoint, name := "", "localhost"
		if v.Engine == "backhaul" {
			endpoint = v.Backhaul.Tunnel
		} else {
			endpoint = v.FRP.Server.Control
			name = "frp.test.invalid"
		}
		pair, e := tls.X509KeyPair(old.cert, old.key)
		must(e)
		probe, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		var last error
		for probe.Err() == nil {
			raw, e := net.DialTimeout("tcp4", endpoint, time.Second)
			if e == nil {
				_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
				// Native FRP recognizes its custom TLS first-byte marker.
				// Backhaul uses an ordinary HTTPS handshake.
				if v.Engine == "frp" {
					_, e = raw.Write([]byte{0x17})
				}
				if e == nil {
					conn := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}})
					e = conn.HandshakeContext(probe)
					if e == nil {
						peer := conn.ConnectionState().PeerCertificates
						_ = conn.Close()
						if len(peer) == 0 || !bytes.Equal(peer[0].Raw, m.leaf.Raw) {
							t.Fatal("actual peer served wrong selected generation")
						}
						t.Log("EXACT_NATIVE_TLS_HANDSHAKE", v.Engine, m.generation)
						return
					}
				}
				_ = raw.Close()
			}
			last = e
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("native selected TLS handshake unavailable", last)
	}
	crash := func(c protocol.Command, phase string) {
		t.Helper()
		f := installedCertificateCrash{Path: path, Phase: phase, Backhaul: registry["backhaul"].(engine.Backhaul), FRP: registry["frp"].(engine.FRP), Command: c}
		raw, e := json.Marshal(f)
		must(e)
		j.Close()
		child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInstalledCertificateCrashHelper$")
		child.Env = append(os.Environ(), "NODRIX_TEST_CERTIFICATE_CRASH="+string(raw))
		out, e := child.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(e, &exit) || exit.ExitCode() != 73 {
			t.Fatalf("expected actual native executor exit: %v %s", e, out)
		}
		j = open()
		run(c, "uncertain")
	}
	recoverCommand := func(old protocol.Command, direction string) protocol.Command {
		c := command("reconcile", old.Resource)
		c.CertificateRecovery = &protocol.CertificateRecovery{OperationID: old.ID, Source: "remote", Fingerprint: old.Fingerprint(), Direction: direction}
		c.Version = c.WireVersion()
		return c
	}
	for _, provider := range []string{protocol.BackhaulWSS, protocol.BackhaulWSSMux, "frp"} {
		t.Run(provider, func(t *testing.T) {
			token := "token-" + provider
			must(os.WriteFile(filepath.Join(credentials, token), []byte("isolated-certificate-fixture-"+provider), 0600))
			certRef, keyRef := old.generation, old.generation
			if provider == protocol.BackhaulWSS {
				certRef, keyRef = "legacy-cert", "legacy-key"
			}
			server, client, release, echo := engine.InstalledCertificatePairForTest(t, provider, provider, token, certRef, keyRef, "fixture-ca")
			release()
			run(command("ensure", server), "verified")
			run(command("ensure", client), "verified")
			echo(ctx, provider+" initial")
			checkTLS(server, old)
			siblingPID := pid(client)
			if siblingPID == "0" || siblingPID == "" {
				t.Fatal("client not running")
			}
			if provider == protocol.BackhaulWSS {
				// Rotation cannot depend on obsolete flat input sources.
				must(os.Remove(filepath.Join(credentials, "legacy-cert")))
				must(os.Remove(filepath.Join(credentials, "legacy-key")))
			}
			c := prepare(server, next.generation)
			target, e := c.CertificateTarget()
			must(e)
			if provider == protocol.BackhaulWSS {
				crash(c, "apply")
				// Original exact prior snapshot is still available; reverse
				// the interrupted application before terminal retirement.
				run(recoverCommand(c, "rollback"), "verified")
				run(c, "rejected")
				checkSpec(server, protocol.InstanceActive)
				echo(ctx, provider+" rollback")
				checkTLS(server, old)
				c = prepare(server, next.generation)
				target, e = c.CertificateTarget()
				must(e)
			}
			if provider == protocol.BackhaulWSSMux {
				crash(c, "finalize")
				// The old snapshot has been retired, but the durable
				// outcome permits exact readback without a second restart.
				after := pid(target)
				run(command("reconcile", server), "verified")
				if pid(target) != after {
					t.Fatal("readback restarted target")
				}
			}
			r := run(c, "verified")
			if r.PreviousCertificateGeneration != old.generation {
				t.Fatal("previous generation not retained", r)
			}
			server = target
			checkSpec(server, protocol.InstanceActive)
			echo(ctx, provider+" active rotation")
			checkTLS(server, next)
			if pid(client) != siblingPID {
				t.Fatal("rotation restarted sibling")
			}
			_, archivedKey, _, e := certificates.Load(store, old.generation, 0)
			must(e)
			clear(archivedKey)
			if provider == protocol.BackhaulWSSMux {
				wait, cancel := context.WithTimeout(ctx, 20*time.Second)
				defer cancel()
				for {
					reading, e := registry["backhaul"].(engine.BackhaulRuntimeObserver).ObserveBackhaulRuntime(wait, server)
					if e == nil && reading.Usage != nil && reading.Usage.State == "observed" && reading.Usage.TotalBytes != nil && *reading.Usage.TotalBytes > 0 {
						t.Log("NATIVE_CERTIFICATE_USAGE_SAMPLE_PASS", *reading.Usage.TotalBytes)
						break
					}
					if wait.Err() != nil {
						t.Fatal("native usage sample never became positive", e)
					}
					time.Sleep(250 * time.Millisecond)
				}
			}
			lifecycle(server, "stop")
			var usage []byte
			usagePath := filepath.Join(binding(server).Directory, "backhaul.json")
			if provider == protocol.BackhaulWSSMux {
				usage, e = os.ReadFile(usagePath)
				must(e)
			}
			pause := prepare(server, third.generation)
			target, e = pause.CertificateTarget()
			must(e)
			run(pause, "verified")
			server = target
			checkSpec(server, protocol.InstanceStopped)
			if pid(server) != "0" {
				t.Fatal("paused rotation activated service")
			}
			if provider == protocol.BackhaulWSSMux {
				got, e := os.ReadFile(usagePath)
				must(e)
				if !bytes.Equal(got, usage) {
					t.Fatal("paused rotation changed retained usage bytes")
				}
			}
			lifecycle(server, "start")
			echo(ctx, provider+" resumed")
			checkTLS(server, third)
			inverse := prepare(server, old.generation)
			target, e = inverse.CertificateTarget()
			must(e)
			if provider == protocol.BackhaulWSSMux {
				crash(inverse, "finalize-drift")
				run(command("reconcile", server), "rejected")
				if pid(target) != "0" {
					t.Fatal("readback unexpectedly activated selected target")
				}
				run(recoverCommand(inverse, "rollback"), "rejected")
				resume := recoverCommand(inverse, "resume")
				run(resume, "verified")
				after := pid(target)
				run(resume, "verified")
				if after == "0" || pid(target) != after {
					t.Fatal("explicit recovery not active or replay restarted target")
				}
				t.Log("INSTALLED_CERTIFICATE_FINALIZED_ACTIVATION_RECOVERY_PASS")
			}
			run(inverse, "verified")
			server = target
			echo(ctx, provider+" explicit inverse")
			checkTLS(server, old)
			if provider == "frp" {
				rotateClient := prepare(client, next.generation)
				newClient, e := rotateClient.CertificateTarget()
				must(e)
				serverPID := pid(server)
				run(rotateClient, "verified")
				client = newClient
				checkSpec(client, protocol.InstanceActive)
				echo(ctx, "FRP client certificate rotation")
				if pid(server) != serverPID {
					t.Fatal("client certificate rotation restarted server")
				}
			}
			run(command("remove", client), "verified")
			run(command("remove", server), "verified")
			t.Log("INSTALLED_MANAGED_CERTIFICATE_APPLICATION_PASS", provider)
		})
	}
}

func fmtID(i int) string { return "fixture-cert-" + strconv.Itoa(i) }
