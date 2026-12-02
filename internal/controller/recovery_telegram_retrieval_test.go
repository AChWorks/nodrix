package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/AChWorks/nodrix/internal/recovery"
)

func TestTelegramBackupRetrieval(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	b, err := createCatalogBackup(ctx, dir, catalogFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	_, artifact, raw := readDownload(t, ctx, dir, b.ID)
	var mode atomic.Int32
	var downloads atomic.Int64
	const token = "123:fixture-secret-token"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("key") != "fixture-secret-query" {
			t.Error("route query lost")
			w.WriteHeader(400)
			return
		}
		switch r.URL.Path {
		case "/proxy/bot" + token + "/sendDocument":
			if err := telegramFixtureRead(r, b.ID, artifact.Bytes, artifact.SHA256, "-1", ""); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			telegramFixtureAck(w, 17, artifact.Bytes, -1)
		case "/proxy/bot" + token + "/getFile":
			if r.Method != "POST" || r.FormValue("file_id") != "fixture-file" {
				t.Error("wrong file lookup")
				w.WriteHeader(400)
				return
			}
			path, unique, size := "documents/file.zip", "fixture-unique", artifact.Bytes
			switch mode.Load() {
			case 1:
				unique = "wrong"
			case 2:
				size++
			case 3:
				path = "../wrong"
			case 4:
				path = "/provider/private-fixture-secret/path.zip"
			case 5:
				w.WriteHeader(400)
				io.WriteString(w, `{"ok":false,"error_code":400,"description":"fixture-secret-provider"}`)
				return
			case 6:
				http.Redirect(w, r, "/redirect", 302)
				return
			case 7:
				io.WriteString(w, `{"ok":true,"error_code":400,"result":{}}`)
				return
			}
			fmt.Fprintf(w, `{"ok":true,"result":{"file_id":"alias","file_unique_id":%q,"file_size":%d,"file_path":%q}}`, unique, size, path)
		case "/proxy/file/bot" + token + "/documents/file.zip":
			downloads.Add(1)
			switch mode.Load() {
			case 8:
				w.Write(raw[:len(raw)-1])
			case 9:
				w.Write(append(bytes.Clone(raw), 1))
			case 10:
				changed := bytes.Clone(raw)
				changed[len(changed)/2] ^= 1
				w.Write(changed)
			case 11:
				http.Redirect(w, r, "/redirect", 302)
			case 12:
				w.WriteHeader(403)
			default:
				w.Write(raw)
			}
		default:
			t.Error("unexpected request")
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	base := server.URL + "/proxy?key=fixture-secret-query"
	d, err := DeliverCatalogBackup(ctx, dir, b.ID, TelegramBackupDestination{BaseURL: base, BotToken: token, ChatID: "-1"}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	file, err := TelegramFileFromDelivery(d)
	if err != nil || file.Artifact == nil || *file.Artifact != artifact {
		t.Fatal("receipt binding", err)
	}
	source := TelegramBackupSource{BaseURL: base, BotToken: token}
	// Prove retrieval needs neither the source catalog nor its original archive.
	if err := os.Remove(filepath.Join(backupDirectory(dir, b.ID), backupArchive)); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "retrieved.zip")
	r, err := RetrieveTelegramBackup(ctx, source, file, dest, server.Client())
	if err != nil || !r.MatchedExpected || r.Artifact == nil || *r.Artifact != artifact {
		t.Fatal("retrieve exact bytes", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("received bytes differ", err)
	}
	info, err := os.Stat(dest)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("private output", err)
	}
	if _, err := recovery.Inspect(ctx, dest); err != nil {
		t.Fatal(err)
	}
	for _, m := range []int32{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12} {
		mode.Store(m)
		out := filepath.Join(dir, fmt.Sprintf("failure-%d.zip", m))
		res, err := RetrieveTelegramBackup(ctx, source, file, out, server.Client())
		encoded, _ := json.Marshal(res)
		if err == nil || res.Artifact != nil || strings.Contains(err.Error(), "fixture-secret") || bytes.Contains(encoded, []byte("fixture-secret")) {
			t.Fatal("failure incorrectly accepted or leaked", m, err)
		}
		if _, err := os.Lstat(out); !os.IsNotExist(err) {
			t.Fatal("failed retrieval published", m, err)
		}
		if m == 4 && (!res.LocalPathAvailable || res.LocalPath == "") {
			t.Fatal("local API path not surfaced privately")
		}
	}
	// Explicit local mapping does not follow the provider path.
	mode.Store(4)
	source.LocalFile = dest
	local := filepath.Join(dir, "local-copy.zip")
	r, err = RetrieveTelegramBackup(ctx, source, file, local, server.Client())
	if err != nil || !r.MatchedExpected || !r.LocalPathAvailable {
		t.Fatal("explicit local mapping", err)
	}
	// Independent file ID without a historical receipt remains usable;
	// report observed integrity rather than an independently matched digest.
	mode.Store(0)
	independent := filepath.Join(dir, "independent.zip")
	r, err = RetrieveTelegramBackup(ctx, source, TelegramBackupFile{FileID: "fixture-file"}, independent, server.Client())
	if err != nil || r.MatchedExpected || r.Artifact == nil || *r.Artifact != artifact {
		t.Fatal("independent retrieval", err)
	}
	if _, err := RetrieveTelegramBackup(ctx, source, file, dest, server.Client()); err == nil {
		t.Fatal("existing destination replaced")
	}
	got, err = os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("existing destination changed", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".nodrix-recovery-") {
			t.Fatal("unpublished partial retained")
		}
	}
	if downloads.Load() == 0 {
		t.Fatal("download not exercised")
	}
}
