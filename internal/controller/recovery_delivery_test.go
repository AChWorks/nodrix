package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func telegramFixtureRead(r *http.Request, wantID string, wantBytes uint64, wantHash, chat, thread string, caption ...*string) error {
	if r.Method != "POST" || r.ContentLength <= int64(wantBytes) {
		return errors.New("wrong request method/framing")
	}
	reader, err := r.MultipartReader()
	if err != nil {
		return err
	}
	fields := map[string]string{}
	documents := 0
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(part)
		closeErr := part.Close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
		if part.FormName() == "document" {
			documents++
			if part.FileName() != "nodrix-"+wantID+".zip" || uint64(len(raw)) != wantBytes || protocol.Digest(raw) != wantHash {
				return errors.New("wrong uploaded ordinary ZIP")
			}
		} else {
			fields[part.FormName()] = string(raw)
		}
	}
	if !strings.Contains(fields["caption"], "NODRIX") || !strings.Contains(fields["caption"], wantID) || !strings.Contains(fields["caption"], fmt.Sprint(wantBytes)) || fields["parse_mode"] != "" || !validBackupCaption(fields["caption"]) {
		return errors.New("missing or invalid plain-text backup caption")
	}
	if len(caption) > 0 {
		*caption[0] = fields["caption"]
	}
	if documents != 1 || fields["chat_id"] != chat || fields["message_thread_id"] != thread {
		return errors.New("wrong selected Telegram destination or document count")
	}
	return nil
}

func telegramFixtureAck(w http.ResponseWriter, id int64, size uint64, chat int64) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"ok":true,"result":{"message_id":%d,"chat":{"id":%d},"document":{"file_id":"fixture-file","file_unique_id":"fixture-unique","file_size":%d}}}`, id, chat, size)
}

func TestTelegramBackupDeliveryAndExplicitRetry(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	backup, err := createCatalogBackup(ctx, dir, catalogFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	artifact := *backup.Completion.Artifact
	thread := int64(42)
	const token = "123456:fixture-secret-token"
	var calls atomic.Int64
	var mode atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/proxy/bot"+token+"/sendDocument" || r.URL.Query().Get("key") != "fixture-secret-query" {
			t.Error("selected API endpoint not retained")
			w.WriteHeader(400)
			return
		}
		if user, pw, ok := r.BasicAuth(); !ok || user != "fixture-user" || pw != "fixture-secret-password" {
			t.Error("explicit proxy authorization not retained")
			w.WriteHeader(400)
			return
		}
		if err := telegramFixtureRead(r, backup.ID, artifact.Bytes, artifact.SHA256, "-100123", "42"); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		switch mode.Load() {
		case 0:
			w.WriteHeader(429)
			io.WriteString(w, `{"ok":false,"error_code":429,"description":"fixture-secret-response","parameters":{"retry_after":7}}`)
		case 1:
			telegramFixtureAck(w, 17, artifact.Bytes, -100123)
		case 2:
			w.WriteHeader(413)
			io.WriteString(w, `{"ok":false,"error_code":413,"description":"fixture-secret-response"}`)
		}
	}))
	defer server.Close()
	base := strings.Replace(server.URL, "://", "://fixture-user:fixture-secret-password@", 1) + "/proxy?key=fixture-secret-query"
	d := TelegramBackupDestination{BaseURL: base, BotToken: token, ChatID: "-100123", MessageThreadID: &thread}
	first, err := DeliverCatalogBackup(ctx, dir, backup.ID, d, server.Client())
	if err == nil || strings.Contains(err.Error(), "fixture-secret") || first.State != DeliveryRejected || first.Completion == nil ||
		first.Completion.HTTPStatus != 429 || first.Completion.ErrorCode != 429 || first.Completion.RetryAfter == nil || *first.Completion.RetryAfter != 7 || calls.Load() != 1 {
		t.Fatal("rate-limited attempt classification", err)
	}
	if first.Intent == nil || first.Intent.Artifact != artifact || first.Intent.Destination.Server != server.URL ||
		first.Intent.Destination.BotID == nil || *first.Intent.Destination.BotID != 123456 || first.Intent.Destination.ChatID != d.ChatID {
		t.Fatal("durable selected delivery intent mismatch")
	}
	listed, err := ListBackupDeliveries(ctx, dir, backup.ID)
	if err != nil || len(listed.Attempts) != 1 || listed.LastDeliveredID != "" || !reflect.DeepEqual(listed.Attempts[0], first) {
		t.Fatal("delivery failure not durably retained", err)
	}
	mode.Store(1)
	second, err := DeliverCatalogBackup(ctx, dir, backup.ID, d, server.Client())
	if err != nil || second.State != DeliveryDelivered || second.ID == first.ID || second.Completion == nil || second.Completion.Receipt == nil ||
		second.Completion.Receipt.MessageID != 17 || second.Completion.Receipt.ChatID != -100123 || calls.Load() != 2 {
		t.Fatal("explicit retry did not deliver", err)
	}
	mode.Store(2)
	third, err := DeliverCatalogBackup(ctx, dir, backup.ID, d, server.Client())
	if err == nil || third.State != DeliveryRejected || third.Completion.ErrorCode != 413 || calls.Load() != 3 {
		t.Fatal("provider size rejection", err)
	}
	listed, err = ListBackupDeliveries(ctx, dir, backup.ID)
	if err != nil || len(listed.Attempts) != 3 || listed.LastDeliveredID != second.ID {
		t.Fatal("last successful delivery lost on later failure", err)
	}
	for _, entry := range listed.Attempts {
		raw, err := json.Marshal(entry)
		if err != nil || bytes.Contains(raw, []byte("fixture-secret")) || bytes.Contains(raw, []byte("fixture-user")) || bytes.Contains(raw, []byte("/proxy")) {
			t.Fatal("credential or arbitrary response stored", err)
		}
	}
	e, a, _ := readDownload(t, ctx, dir, backup.ID)
	if e.State != BackupCompleted || a != artifact || readCatalog(t, dir).LastCompletedID != backup.ID {
		t.Fatal("delivery failure or retry altered local backup")
	}
}

func TestTelegramBackupUncertainAndNoAutomaticReplay(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	backup, err := createCatalogBackup(ctx, dir, catalogFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	a := *backup.Completion.Artifact
	for _, tc := range []struct {
		name    string
		handler func(http.ResponseWriter, *http.Request)
	}{
		{"lost_ack", func(w http.ResponseWriter, r *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
		}},
		{"upstream_failure", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(502)
			io.WriteString(w, `{"ok":false,"error_code":502}`)
		}},
		{"wrong_chat", func(w http.ResponseWriter, _ *http.Request) { telegramFixtureAck(w, 17, a.Bytes, -2) }},
		{"wrong_size", func(w http.ResponseWriter, _ *http.Request) { telegramFixtureAck(w, 17, a.Bytes+1, -1) }},
		{"pending_id", func(w http.ResponseWriter, _ *http.Request) { telegramFixtureAck(w, 0, a.Bytes, -1) }},
		{"malformed", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "{") }},
		{"trailing", func(w http.ResponseWriter, _ *http.Request) {
			telegramFixtureAck(w, 17, a.Bytes, -1)
			io.WriteString(w, " {}")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if err := telegramFixtureRead(r, backup.ID, a.Bytes, a.SHA256, "-1", ""); err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				tc.handler(w, r)
			}))
			defer server.Close()
			d := TelegramBackupDestination{BaseURL: server.URL, BotToken: "1:fixture-secret", ChatID: "-1"}
			entry, err := DeliverCatalogBackup(ctx, dir, backup.ID, d, server.Client())
			if err == nil || strings.Contains(err.Error(), "fixture-secret") || entry.State != DeliveryOutcomeUnknown || entry.Intent == nil ||
				entry.Completion == nil || entry.Completion.Receipt != nil || calls.Load() != 1 {
				t.Fatal("ambiguous delivery presented as success/failure or replayed", err)
			}
			listed, err := ListBackupDeliveries(ctx, dir, backup.ID)
			if err != nil || listed.LastDeliveredID != "" {
				t.Fatal("uncertain result changed success frontier", err)
			}
		})
	}
	// A redirect is not an independently authorized destination.
	var redirected atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1); w.WriteHeader(500) }))
	defer other.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	entry, err := DeliverCatalogBackup(ctx, dir, backup.ID, TelegramBackupDestination{BaseURL: redirect.URL, BotToken: "1:fixture-secret", ChatID: "-1"}, redirect.Client())
	if err == nil || entry.State != DeliveryOutcomeUnknown || redirected.Load() != 0 {
		t.Fatal("backup redirected to unselected endpoint", err)
	}
	// Explicit early rejection can arrive while the body writer is
	// active. The request body close synchronizes all file/digest access.
	early := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		w.WriteHeader(413)
		io.WriteString(w, `{"ok":false,"error_code":413}`)
	}))
	defer early.Close()
	entry, err = DeliverCatalogBackup(ctx, dir, backup.ID, TelegramBackupDestination{BaseURL: early.URL, BotToken: "1:fixture-secret", ChatID: "-1"}, early.Client())
	if err == nil || (entry.State != DeliveryRejected && entry.State != DeliveryOutcomeUnknown) {
		t.Fatal("early response misclassified", err)
	}
}

func TestTelegramBackupContradictoryAcknowledgements(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	backup, err := createCatalogBackup(ctx, dir, catalogFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	a := *backup.Completion.Artifact
	// Optional size and topic observations are deliberately omitted.
	const message = `{"message_id":17,"chat":{"id":-1},"document":{"file_id":"fixture","file_unique_id":"fixture-unique"}}`
	wait := int64(7)
	cases := []struct {
		name, body, state string
		status, code      int
		retryAfter        *int64
	}{
		{"normal_success", `{"ok":true,"result":` + message + `}`, DeliveryDelivered, 200, 0, nil},
		{"success_with_error", `{"ok":true,"error_code":429,"parameters":{"retry_after":7},"result":` + message + `}`, DeliveryOutcomeUnknown, 200, 429, &wait},
		{"success_with_error_only", `{"ok":true,"error_code":429,"result":` + message + `}`, DeliveryOutcomeUnknown, 200, 429, nil},
		{"success_with_retry_after", `{"ok":true,"parameters":{"retry_after":7},"result":` + message + `}`, DeliveryOutcomeUnknown, 200, 0, &wait},
		{"failure_with_message", `{"ok":false,"error_code":429,"parameters":{"retry_after":7},"result":` + message + `}`, DeliveryOutcomeUnknown, 429, 429, &wait},
		{"proxy_failure_with_message", `{"ok":false,"error_code":413,"result":` + message + `}`, DeliveryOutcomeUnknown, 200, 413, nil},
		{"failure_with_partial_message", `{"ok":false,"error_code":413,"result":{"message_id":17}}`, DeliveryOutcomeUnknown, 413, 413, nil},
		{"valid_proxy_rejection", `{"ok":false,"error_code":413,"result":null}`, DeliveryRejected, 200, 413, nil},
		{"valid_empty_result_rejection", `{"ok":false,"error_code":429,"result":{},"parameters":{"retry_after":7}}`, DeliveryRejected, 429, 429, &wait},
		{"valid_size_rejection", `{"ok":false,"error_code":413}`, DeliveryRejected, 413, 413, nil},
	}
	var last string
	for index, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if err := telegramFixtureRead(r, backup.ID, a.Bytes, a.SHA256, "-1", "42"); err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer server.Close()
			thread := int64(42)
			d := TelegramBackupDestination{BaseURL: server.URL, BotToken: "1:fixture-secret", ChatID: "-1", MessageThreadID: &thread}
			e, err := DeliverCatalogBackup(ctx, dir, backup.ID, d, server.Client())
			if calls.Load() != 1 || e.Intent == nil || e.Completion == nil || e.State != tc.state || e.Completion.State != tc.state ||
				e.Completion.HTTPStatus != tc.status || e.Completion.ErrorCode != tc.code ||
				!reflect.DeepEqual(e.Completion.RetryAfter, tc.retryAfter) || e.Intent.Artifact != a {
				t.Fatalf("acknowledgement got state=%s want=%s: %v", e.State, tc.state, err)
			}
			if tc.state == DeliveryDelivered {
				if err != nil || e.Completion.Receipt == nil || e.Completion.Receipt.FileSize != nil || e.Completion.Receipt.MessageThreadID != nil {
					t.Fatal("normal success invented optional evidence", err)
				}
				last = e.ID
			} else if err == nil || e.Completion.Receipt != nil || e.Completion.Failure == nil {
				t.Fatal("unconfirmed attempt retained a definitive receipt", err)
			}
			listed, err := ListBackupDeliveries(ctx, dir, backup.ID)
			if err != nil || len(listed.Attempts) != index+1 || listed.LastDeliveredID != last {
				t.Fatal("acknowledgement changed historical success frontier", err)
			}
			var matched bool
			for _, attempt := range listed.Attempts {
				if attempt.ID == e.ID {
					matched = reflect.DeepEqual(attempt, e)
				}
			}
			if !matched {
				t.Fatal("durable response classification differs from immediate result")
			}
			_, got, _ := readDownload(t, ctx, dir, backup.ID)
			if got != a {
				t.Fatal("response altered original backup")
			}
		})
	}
}

func TestTelegramBackupContradictoryDurableCompletions(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	backup, err := createCatalogBackup(ctx, dir, catalogFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	a := *backup.Completion.Artifact
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := telegramFixtureRead(r, backup.ID, a.Bytes, a.SHA256, "-1", ""); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		telegramFixtureAck(w, 17, a.Bytes, -1)
	}))
	defer server.Close()
	d := TelegramBackupDestination{BaseURL: server.URL, BotToken: "1:fixture-secret", ChatID: "-1"}
	previous, err := DeliverCatalogBackup(ctx, dir, backup.ID, d, server.Client())
	if err != nil || previous.State != DeliveryDelivered {
		t.Fatal("previous delivery", err)
	}
	wait := int64(7)
	cases := []struct {
		name   string
		modify func(*BackupDeliveryCompletion)
	}{
		{"delivered_with_error", func(c *BackupDeliveryCompletion) { c.ErrorCode = 429 }},
		{"delivered_with_retry_after", func(c *BackupDeliveryCompletion) { c.RetryAfter = &wait }},
		{"rejected_with_receipt", func(c *BackupDeliveryCompletion) {
			c.State = DeliveryRejected
			c.HTTPStatus = 429
			c.ErrorCode = 429
			c.Failure = &BackupFailure{Class: "telegram_rejected"}
		}},
	}
	for index, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := diagnostic.NewRequestID()
			j, err := createRecoveryOperationJournal(filepath.Join(backupDirectory(dir, backup.ID), deliveryPrefix+id), id)
			if err != nil {
				t.Fatal(err)
			}
			defer j.root.Close()
			intent := *previous.Intent
			intent.ID = id
			intent.At = time.Now().UTC()
			if err := j.publish(deliveryIntentMember, intent); err != nil {
				t.Fatal(err)
			}
			completion := *previous.Completion
			completion.ID = id
			completion.At = previous.Completion.At.Add(time.Second)
			tc.modify(&completion)
			if err := j.publish(recoveryOperationResult, completion); err != nil {
				t.Fatal(err)
			}
			e := readBackupDelivery(j.root, backup.ID, id)
			if e.State != DeliveryRecordInvalid || e.RecordFailure == nil || e.Completion != nil || !reflect.DeepEqual(e.Intent, &intent) {
				t.Fatalf("contradictory durable record state=%s", e.State)
			}
			listed, err := ListBackupDeliveries(ctx, dir, backup.ID)
			if err != nil || len(listed.Attempts) != index+2 || listed.LastDeliveredID != previous.ID {
				t.Fatal("contradictory durable completion replaced earlier success", err)
			}
			_, got, _ := readDownload(t, ctx, dir, backup.ID)
			if got != a {
				t.Fatal("contradictory record changed backup")
			}
		})
	}
}

func TestTelegramBackupAdmissionAndRecordFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	backup, err := createCatalogBackup(ctx, dir, catalogFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	a := *backup.Completion.Artifact
	var calls atomic.Int64
	var failRecord atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if err := telegramFixtureRead(r, backup.ID, a.Bytes, a.SHA256, "-1", ""); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		if failRecord.Load() {
			entries, err := os.ReadDir(backupDirectory(dir, backup.ID))
			if err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			for _, e := range entries {
				if !strings.HasPrefix(e.Name(), deliveryPrefix) {
					continue
				}
				path := filepath.Join(backupDirectory(dir, backup.ID), e.Name(), recoveryOperationResult)
				if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
					if err := os.Mkdir(path, 0700); err != nil {
						t.Error(err)
					}
				}
			}
		}
		telegramFixtureAck(w, 17, a.Bytes, -1)
	}))
	defer server.Close()
	d := TelegramBackupDestination{BaseURL: server.URL, BotToken: "1:fixture-secret", ChatID: "-1"}
	path := filepath.Join(backupDirectory(dir, backup.ID), backupArchive)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	entry, err := DeliverCatalogBackup(ctx, dir, backup.ID, d, server.Client())
	if err == nil || entry.State != DeliveryNotStarted || entry.Intent != nil || calls.Load() != 0 {
		t.Fatal("unverified artifact reached remote transport", err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	bad := d
	bad.BotToken = ""
	entry, err = DeliverCatalogBackup(ctx, dir, backup.ID, bad, server.Client())
	if err == nil || entry.State != DeliveryNotStarted || entry.Intent != nil || calls.Load() != 0 {
		t.Fatal("invalid configuration reached remote transport", err)
	}
	// Remote success with local completion-publication failure: earlier
	// intent remains; do not replay or erase the local backup.
	failRecord.Store(true)
	entry, err = DeliverCatalogBackup(ctx, dir, backup.ID, d, server.Client())
	if err == nil || entry.State != DeliveryRecordInvalid || entry.Intent == nil || entry.Completion != nil ||
		entry.ObservedCompletion == nil || entry.ObservedCompletion.State != DeliveryDelivered ||
		entry.ObservedCompletion.Receipt == nil || entry.ObservedCompletion.Receipt.MessageID != 17 || calls.Load() != 1 {
		t.Fatal("lost result publication treated as durable success", err)
	}
	// A complete intended attempt with no terminal event stays unknown
	// when reopened independently, not automatically retried.
	id := diagnostic.NewRequestID()
	j, err := createRecoveryOperationJournal(filepath.Join(backupDirectory(dir, backup.ID), deliveryPrefix+id), id)
	if err != nil {
		t.Fatal(err)
	}
	intent := *entry.Intent
	intent.ID = id
	if err := j.publish(deliveryIntentMember, intent); err != nil {
		t.Fatal(err)
	}
	j.root.Close()
	listed, err := ListBackupDeliveries(ctx, dir, backup.ID)
	if err != nil || len(listed.Attempts) != 4 || listed.LastDeliveredID != "" {
		t.Fatal("failed/uncertain record list", err)
	}
	found := false
	for _, attempt := range listed.Attempts {
		if attempt.ID == id {
			found = attempt.State == DeliveryOutcomeUnknown && attempt.Completion == nil
		}
	}
	if !found {
		t.Fatal("uncompleted intent not retained as unknown")
	}
	_, got, _ := readDownload(t, ctx, dir, backup.ID)
	if got != a {
		t.Fatal("delivery record failure changed local backup")
	}
}

func TestTelegramDestinationAndBody(t *testing.T) {
	endpoint, e, err := telegramRequestDestination(TelegramBackupDestination{BotToken: "1:fixture-secret", ChatID: "@fixture"})
	if err != nil || endpoint != "https://api.telegram.org/bot1:fixture-secret/sendDocument" || e.Server != "https://api.telegram.org" {
		t.Fatal("default API endpoint", err)
	}
	for _, base := range []string{"file:///tmp/x", "not-an-endpoint"} {
		if _, _, err := telegramRequestDestination(TelegramBackupDestination{BaseURL: base, BotToken: "1:fixture-secret", ChatID: "@fixture"}); err == nil {
			t.Fatal("invalid destination admitted")
		}
	}
	// A body can be closed concurrently by a transport and caller.
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	if err := w.WriteField("fixture", "fixture"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	body := &telegramUploadBody{reader: bytes.NewReader(b.Bytes())}
	if err := body.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := body.Read(make([]byte, 1)); !errors.Is(err, os.ErrClosed) {
		t.Fatal("closed body read", err)
	}
}

type telegramRoundTripper func(*http.Request) (*http.Response, error)

func (r telegramRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return r(req) }

func TestTelegramBackupEarlySuccessWithoutUpload(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	backup, err := createCatalogBackup(ctx, dir, catalogFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	a := *backup.Completion.Artifact
	calls := 0
	client := &http.Client{Transport: telegramRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		r.Body.Close()
		body := fmt.Sprintf(`{"ok":true,"result":{"message_id":17,"chat":{"id":-1},"document":{"file_id":"fixture","file_unique_id":"fixture-unique","file_size":%d}}}`, a.Bytes)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
	entry, err := DeliverCatalogBackup(ctx, dir, backup.ID, TelegramBackupDestination{BaseURL: "http://fixture.invalid", BotToken: "1:fixture", ChatID: "-1"}, client)
	if err == nil || entry.State != DeliveryOutcomeUnknown || calls != 1 || entry.Completion.Receipt != nil {
		t.Fatal("early success without upload admitted", err)
	}
}

func TestTelegramReceiptOptionalDestinationEvidence(t *testing.T) {
	thread, other := int64(42), int64(43)
	a := BackupArtifact{Bytes: 1}
	d := TelegramDestinationEvidence{ChatID: "@Fixture", MessageThreadID: &thread}
	r := &TelegramDeliveryReceipt{MessageID: 1, ChatID: -1, FileID: "fixture", FileUniqueID: "unique"}
	if !telegramReceiptMatches(d, a, r) {
		t.Fatal("absent optional observation invented a conflict")
	}
	r.ChatUsername = "fixture"
	r.MessageThreadID = &thread
	if !telegramReceiptMatches(d, a, r) {
		t.Fatal("matching optional evidence")
	}
	r.MessageThreadID = &other
	if telegramReceiptMatches(d, a, r) {
		t.Fatal("wrong topic acknowledged")
	}
	r.MessageThreadID = &thread
	r.ChatUsername = "other"
	if telegramReceiptMatches(d, a, r) {
		t.Fatal("wrong username acknowledged")
	}
	d.DirectMessagesTopicID = &thread
	r.ChatUsername = "fixture"
	r.DirectMessagesTopicID = &other
	if telegramReceiptMatches(d, a, r) {
		t.Fatal("wrong direct messages topic acknowledged")
	}
}
