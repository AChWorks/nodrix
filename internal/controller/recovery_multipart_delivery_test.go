package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/recovery"
)

func TestTelegramMultipartSizes(t *testing.T) {
	for _, tc := range []struct {
		d            TelegramBackupDestination
		upload, part uint64
		fail         bool
	}{
		{TelegramBackupDestination{}, 45_000_000, 45_000_000, false},
		{TelegramBackupDestination{PartBytes: 30_000_000}, 45_000_000, 30_000_000, false},
		{TelegramBackupDestination{MaxDocumentBytes: 50_000_000, PartBytes: 49_000_000}, 50_000_000, 49_000_000, false},
		{TelegramBackupDestination{BaseURL: "http://localhost:8081", MaxDocumentBytes: 2_000_000_000}, 2_000_000_000, 45_000_000, false},
		{TelegramBackupDestination{BaseURL: "https://api.telegram.org", MaxDocumentBytes: 50_000_001}, 0, 0, true},
		{TelegramBackupDestination{MaxDocumentBytes: 10_000, PartBytes: 10_001}, 0, 0, true},
	} {
		u, p, err := telegramMultipartSizes(tc.d)
		if (err != nil) != tc.fail || u != tc.upload || p != tc.part {
			t.Fatalf("sizes %d %d: %v", u, p, err)
		}
	}
}

func TestMultipartScheduledResumeAndOfflineMerge(t *testing.T) {
	ctx := context.Background()
	catalog := t.TempDir()
	download := t.TempDir()
	var mu sync.Mutex
	var filenames, accepted, captions []string
	var rejected bool
	var policy BackupDeliveryPolicy
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		m, err := r.MultipartReader()
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		var path, name, caption string
		var size int64
		for {
			part, err := m.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Error(err)
				return
			}
			if part.FormName() == "document" {
				name = part.FileName()
				f, err := os.CreateTemp(download, "received-*.zip")
				if err != nil {
					t.Error(err)
					return
				}
				path = f.Name()
				size, err = io.Copy(f, part)
				f.Close()
				if err != nil || size > int64(policy.Destination.PartBytes) {
					t.Error("part upload size", size, err)
					return
				}
			}
			if part.FormName() == "caption" {
				raw, e := io.ReadAll(part)
				if e != nil {
					t.Error(e)
				}
				caption = string(raw)
			}
			part.Close()
		}
		if path == "" {
			t.Error("missing document")
			return
		}
		filenames = append(filenames, name)
		captions = append(captions, caption)
		if len(accepted) == 1 && !rejected {
			rejected = true
			os.Remove(path)
			w.WriteHeader(429)
			io.WriteString(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":0}}`)
			return
		}
		accepted = append(accepted, path)
		id := len(accepted)
		fmt.Fprintf(w, `{"ok":true,"result":{"message_id":%d,"chat":{"id":-100123},"document":{"file_id":"file-%d","file_unique_id":"unique-%d","file_size":%d}}}`, id, id, id, size)
	}))
	defer server.Close()
	policy = BackupDeliveryPolicy{ID: "multipart-v1", ScheduleID: "nightly", Catalog: catalog, CheckInterval: time.Second, RetryInterval: time.Nanosecond,
		Destination: TelegramBackupDestination{BaseURL: server.URL, BotToken: "123:fixture-only", ChatID: "-100123", MaxDocumentBytes: 450_000, PartBytes: 450_000, CaptionLanguage: "fa"}}
	selection, err := policy.Selection()
	if err != nil {
		t.Fatal(err)
	}
	backup, err := createCatalogBackupForSchedule(ctx, catalog, policy.ScheduleID, catalogFixture(t), selection)
	if err != nil {
		t.Fatal(err)
	}
	a := *backup.Completion.Artifact
	if a.Bytes <= policy.Destination.MaxDocumentBytes {
		t.Fatal("fixture must split")
	}
	if err = sweepScheduledBackupDelivery(ctx, policy, selection, server.Client()); err != nil {
		t.Fatal(err)
	}
	h, err := ListBackupDeliveries(ctx, catalog, backup.ID)
	if err != nil || len(h.Attempts) != 1 {
		t.Fatal("initial delivery", err)
	}
	first := h.Attempts[0]
	if first.State != DeliveryRejected || first.DeliveredParts != 1 || len(first.Parts) != 2 || h.LastDeliveredID != "" || first.Completion.ErrorCode != 429 {
		t.Fatalf("partial evidence: %s %d %d", first.State, first.DeliveredParts, len(first.Parts))
	}
	// A new sweep reads the saved logical delivery and resumes the rejected
	// part; it must not start a new logical delivery or replay part one.
	policy.Destination.CaptionLanguage = "en" // existing attempt retains its original locale
	if err = sweepScheduledBackupDelivery(ctx, policy, selection, server.Client()); err != nil {
		t.Fatal(err)
	}
	h, err = ListBackupDeliveries(ctx, catalog, backup.ID)
	if err != nil || len(h.Attempts) != 1 {
		t.Fatal("resume created duplicate delivery", err)
	}
	last := h.Attempts[0]
	if last.ID != first.ID || last.State != DeliveryDelivered || last.DeliveredParts != last.Intent.Multipart.Set.Count() || h.LastDeliveredID != last.ID || last.Completion.Receipt != nil {
		t.Fatal("logical completion not bound to all part receipts")
	}
	if _, err = TelegramFileFromDelivery(last); err == nil {
		t.Fatal("multipart delivered treated as single-file retrieval")
	}
	if err = sweepScheduledBackupDelivery(ctx, policy, selection, server.Client()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	names := append([]string{}, filenames...)
	paths := append([]string{}, accepted...)
	texts := append([]string{}, captions...)
	mu.Unlock()
	if len(texts) != len(names) || len(texts) < 3 || texts[1] != texts[2] {
		t.Fatal("multipart captions not stable across resume")
	}
	for i, caption := range texts {
		if !strings.Contains(caption, "پشتیبان NODRIX") || !strings.Contains(caption, backup.ID) || !strings.Contains(caption, fmt.Sprint(a.Bytes)) || !strings.Contains(caption, a.SnapshotAt.UTC().Format("2006-01-02 15:04:05 UTC")) || !validBackupCaption(caption) {
			t.Fatalf("bad multipart caption %d", i)
		}
	}
	if !strings.Contains(texts[0], "بخش 1 از") || !strings.Contains(texts[1], "بخش 2 از") {
		t.Fatal("part order missing")
	}
	if len(names) != len(paths)+1 || names[1] != names[2] || names[0] == names[1] {
		t.Fatal("successful part repeated or rejected part skipped", names)
	}
	for i, n := range names {
		if i != 2 && i != 1 && i != 0 && n == names[0] {
			t.Fatal("first part replayed")
		}
	}
	if uint64(len(paths)) != last.DeliveredParts {
		t.Fatal("provider file count")
	}
	server.Close()
	// All downloaded files are independent of provider, credentials,
	// source database and source catalog at recovery time.
	for l, r := 0, len(paths)-1; l < r; l, r = l+1, r-1 {
		paths[l], paths[r] = paths[r], paths[l]
	}
	out := filepath.Join(download, "merged.zip")
	merged, err := recovery.MergeParts(ctx, out, paths, recovery.ArchiveExpectation{Bytes: &a.Bytes, SHA256: a.SHA256})
	if err != nil || merged.SHA256 != a.SHA256 || merged.Bytes != a.Bytes {
		t.Fatal("offline merge", err)
	}
	reopened, err := ListBackupDeliveries(ctx, catalog, backup.ID)
	if err != nil || !reflect.DeepEqual(reopened, h) {
		t.Fatal("durable delivery evidence changed", err)
	}
	usage, err := InspectBackupStorage(ctx, []string{catalog})
	if err != nil || usage.Partial || usage.Catalogs[0].UnclassifiedEntries != 0 ||
		usage.Categories[0].ObservedFiles != 1 || usage.Categories[0].ApparentBytes != a.Bytes ||
		usage.Categories[1].ObservedFiles < len(last.Parts)*3 {
		t.Fatal("multipart records not attributed to the existing catalog storage inventory", err)
	}
	data, err := json.Marshal(last)
	if err != nil || strings.Contains(string(data), "fixture-only") {
		t.Fatal("credential in history")
	}
	t.Logf("MULTIPART_RESUME_PASS original_bytes=%d parts=%d attempts=%d", a.Bytes, len(paths), len(names))
}

func TestMultipartUnknownIsNotRetried(t *testing.T) {
	ctx := context.Background()
	catalog := t.TempDir()
	backup, err := createCatalogBackup(ctx, catalog, catalogFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(502)
		io.WriteString(w, `{"ok":false,"error_code":502}`)
	}))
	defer server.Close()
	d := TelegramBackupDestination{BaseURL: server.URL, BotToken: "123:fixture", ChatID: "-100", MaxDocumentBytes: 450_000, PartBytes: 450_000}
	first, err := DeliverCatalogBackup(ctx, catalog, backup.ID, d, server.Client())
	if err == nil || first.State != DeliveryOutcomeUnknown || calls != 1 || len(first.Parts) != 1 {
		t.Fatal("uncertain first part", err)
	}
	second, err := ResumeMultipartBackupDelivery(ctx, catalog, backup.ID, first.ID, d, server.Client())
	if err == nil || second.State != DeliveryOutcomeUnknown || calls != 1 {
		t.Fatal("uncertain part was replayed", err)
	}
	// Simulate lost result after admission, retaining the private intent.
	dir := filepath.Join(backupDirectory(catalog, backup.ID), deliveryPrefix+first.ID, partAttemptName(0, 1))
	if err = os.Remove(filepath.Join(dir, recoveryOperationResult)); err != nil {
		t.Fatal(err)
	}
	second, err = ResumeMultipartBackupDelivery(ctx, catalog, backup.ID, first.ID, d, server.Client())
	if err == nil || second.State != DeliveryOutcomeUnknown || calls != 1 {
		t.Fatal("admitted send without result was replayed", err)
	}
}

func TestMultipartRecordCannotMoveReceiptAcrossParts(t *testing.T) {
	ctx := context.Background()
	catalog := t.TempDir()
	backup, err := createCatalogBackup(ctx, catalog, catalogFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		m, err := r.MultipartReader()
		if err != nil {
			t.Error(err)
			return
		}
		var size int64
		for {
			p, e := m.NextPart()
			if e == io.EOF {
				break
			}
			if e != nil {
				t.Error(e)
				return
			}
			n, _ := io.Copy(io.Discard, p)
			if p.FormName() == "document" {
				size = n
			}
			p.Close()
		}
		// Same provider acknowledgement for distinct parts is contradictory.
		fmt.Fprintf(w, `{"ok":true,"result":{"message_id":17,"chat":{"id":-100},"document":{"file_id":"same-file","file_unique_id":"same-unique","file_size":%s}}}`, strconv.FormatInt(size, 10))
	}))
	defer server.Close()
	d := TelegramBackupDestination{BaseURL: server.URL, BotToken: "123:fixture", ChatID: "-100", MaxDocumentBytes: 450_000, PartBytes: 450_000}
	e, err := DeliverCatalogBackup(ctx, catalog, backup.ID, d, server.Client())
	if err == nil || e.State != DeliveryOutcomeUnknown || e.DeliveredParts != 1 || calls != 2 {
		t.Fatal("conflicting acknowledgement did not stop delivery", err)
	}
}

func TestMultipartPreservesObservedReceiptOnRecordFailure(t *testing.T) {
	ctx := context.Background()
	catalog := t.TempDir()
	backup, err := createCatalogBackup(ctx, catalog, catalogFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		m, err := r.MultipartReader()
		if err != nil {
			t.Error(err)
			return
		}
		var size uint64
		for {
			p, e := m.NextPart()
			if e == io.EOF {
				break
			}
			if e != nil {
				t.Error(e)
				return
			}
			n, e := io.Copy(io.Discard, p)
			if e != nil {
				t.Error(e)
				return
			}
			if p.FormName() == "document" {
				size = uint64(n)
			}
			p.Close()
		}
		// Force result publication failure after the actual remote effect
		// was admitted. The live receipt is still useful, but not durable.
		matches, err := filepath.Glob(filepath.Join(backupDirectory(catalog, backup.ID), deliveryPrefix+"*", partAttemptName(0, 1)))
		if err != nil || len(matches) != 1 {
			t.Error("missing exact part attempt", err)
			return
		}
		if err = os.Mkdir(filepath.Join(matches[0], recoveryOperationResult), 0700); err != nil {
			t.Error(err)
			return
		}
		telegramFixtureAck(w, 42, size, -100)
	}))
	defer server.Close()
	d := TelegramBackupDestination{BaseURL: server.URL, BotToken: "123:fixture", ChatID: "-100", MaxDocumentBytes: 450_000, PartBytes: 450_000}
	e, err := DeliverCatalogBackup(ctx, catalog, backup.ID, d, server.Client())
	if err == nil || e.RecordFailure == nil || e.ObservedPart == nil || e.ObservedPart.Index != 0 ||
		e.ObservedPart.Completion == nil || e.ObservedPart.Completion.Receipt == nil ||
		e.ObservedPart.Completion.Receipt.MessageID != 42 || e.State != DeliveryRecordInvalid || calls != 1 {
		t.Fatal("independent acknowledgement not preserved on failed publication", err)
	}
	h, err := ListBackupDeliveries(ctx, catalog, backup.ID)
	if err != nil || len(h.Attempts) != 1 || h.Attempts[0].ObservedPart != nil || h.LastDeliveredID != "" {
		t.Fatal("non-durable result became durable success", err)
	}
	if _, err = ResumeMultipartBackupDelivery(ctx, catalog, backup.ID, e.ID, d, server.Client()); err == nil || calls != 1 {
		t.Fatal("invalid result was replayed", err)
	}
}

// Configured manual delivery has the same durable destination identity
// as scheduler admission, without requiring a scheduled backup.
func TestConfiguredManualMultipartGeneration(t *testing.T) {
	ctx := context.Background()
	catalog := t.TempDir()
	b, err := createCatalogBackup(ctx, catalog, catalogFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	var routes []string
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		route := strings.Split(r.URL.Path, ":")[0]
		routes = append(routes, route)
		reader, e := r.MultipartReader()
		if e != nil {
			t.Error(e)
			w.WriteHeader(400)
			return
		}
		var name string
		var size int64
		for {
			part, e := reader.NextPart()
			if e == io.EOF {
				break
			}
			if e != nil {
				t.Error(e)
				w.WriteHeader(400)
				return
			}
			n, _ := io.Copy(io.Discard, part)
			if part.FormName() == "document" {
				name = part.FileName()
				size = n
			}
			part.Close()
		}
		names = append(names, name)
		if len(names) == 2 {
			w.WriteHeader(429)
			io.WriteString(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":0}}`)
			return
		}
		fmt.Fprintf(w, `{"ok":true,"result":{"message_id":%d,"chat":{"id":-100123},"document":{"file_id":"fixture-file-%d","file_unique_id":"fixture-unique-%d","file_size":%d}}}`, len(names), len(names), len(names), size)
	}))
	defer server.Close()
	p := BackupDeliveryPolicy{ID: "manual-v1", ScheduleID: "paused-fixture", Catalog: catalog, CheckInterval: time.Hour, Paused: true, Destination: TelegramBackupDestination{BaseURL: server.URL, BotToken: "123:fixture-only", ChatID: "-100123", MaxDocumentBytes: 450_000, PartBytes: 450_000}}
	first, err := DeliverSelectedCatalogBackup(ctx, catalog, b.ID, p, server.Client())
	if err == nil || first.State != DeliveryRejected || first.DeliveredParts != 1 || first.Selection == nil || first.Selection.ID != p.ID {
		t.Fatal("partial configured manual delivery not attributed", err)
	}
	changed := p
	changed.ID = "manual-v2"
	changed.Destination.BotToken = "123:rotated-fixture"
	if _, err = ResumeSelectedMultipartBackupDelivery(ctx, catalog, b.ID, first.ID, changed, server.Client()); err == nil {
		t.Fatal("changed destination generation accepted")
	}
	other := p
	other.ID = "other-bot"
	other.Destination.BotToken = "456:other-fixture"
	if _, err = ResumeSelectedMultipartBackupDelivery(ctx, catalog, b.ID, first.ID, other, server.Client()); err == nil {
		t.Fatal("different bot accepted")
	}
	mu.Lock()
	calls := len(names)
	mu.Unlock()
	if calls != 2 {
		t.Fatal("conflicting destination emitted a request")
	}
	final, err := ResumeSelectedMultipartBackupDelivery(ctx, catalog, b.ID, first.ID, p, server.Client())
	if err != nil || final.State != DeliveryDelivered || final.DeliveredParts != final.Intent.Multipart.Set.Count() || final.Selection == nil || final.Selection.ID != p.ID {
		t.Fatal("original manual generation not resumed", err)
	}
	history, err := ListBackupDeliveries(ctx, catalog, b.ID)
	if err != nil || len(history.Attempts) != 1 || history.Attempts[0].ID != first.ID {
		t.Fatal("resume created another logical attempt", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(names) < 3 || names[1] != names[2] || names[0] == names[1] {
		t.Fatal("wrong multipart replay")
	}
	for _, route := range routes {
		if route != "/bot123" {
			t.Fatal("incorrect fixture bot route")
		}
	}
	for _, name := range names[1:] {
		if name == names[0] {
			t.Fatal("acknowledged first part replayed")
		}
	}
}
