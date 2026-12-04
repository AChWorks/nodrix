package controller

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func alertFixtureMessage() AlertMessage {
	return AlertMessage{ID: protocol.Digest([]byte("fixture-delivery")), Epoch: "epoch-a", Policy: "fixture-policy", Revision: "r1", Node: "node-a", Resource: "probe:fixture", Severity: "warning", Event: "resolved", Reason: "sampled_response_confirmed", Incident: protocol.Digest([]byte("fixture-incident")), Sequence: 3, ObservedAt: time.Unix(100, 0).UTC()}
}
func TestTelegramAlertChannelEvidence(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("123:fixture-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	var mode atomic.Value
	mode.Store("ok")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.URL.Path != "/proxy/bot123:fixture-secret/sendMessage" {
			t.Error("unexpected fixture endpoint", r.Method)
			w.WriteHeader(400)
			return
		}
		var body map[string]any
		if json.NewDecoder(r.Body).Decode(&body) != nil || body["chat_id"] != "-12345" || body["message_thread_id"] != float64(7) || !strings.Contains(fmt.Sprint(body["text"]), "resolved") || body["parse_mode"] != nil {
			t.Error("unexpected notification payload")
			w.WriteHeader(400)
			return
		}
		switch mode.Load().(string) {
		case "ok":
			io.WriteString(w, `{"ok":true,"result":{"message_id":19,"chat":{"id":-12345},"message_thread_id":7}}`)
		case "rate":
			w.WriteHeader(429)
			io.WriteString(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":3},"description":"fixture-secret"}`)
		case "reject":
			w.WriteHeader(400)
			io.WriteString(w, `{"ok":false,"error_code":400,"description":"fixture-secret"}`)
		case "mismatch":
			io.WriteString(w, `{"ok":true,"result":{"message_id":19,"chat":{"id":-999},"message_thread_id":7}}`)
		case "contradict":
			w.WriteHeader(429)
			io.WriteString(w, `{"ok":false,"error_code":429,"result":{"message_id":19,"chat":{"id":-12345}}}`)
		case "trailing":
			io.WriteString(w, `{"ok":true,"result":{"message_id":19,"chat":{"id":-12345}}}{}`)
		case "redirect":
			http.Redirect(w, r, "/wrong", http.StatusTemporaryRedirect)
		case "lost":
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
		}
	}))
	defer server.Close()
	thread := int64(7)
	ch, err := NewTelegramAlertChannel("telegram", TelegramAlertConfig{BaseURL: server.URL + "/proxy", BotID: 123, TokenFile: token, ChatID: "-12345", MessageThreadID: &thread}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	m := alertFixtureMessage()
	for _, tc := range []struct {
		mode, state string
		retry       bool
	}{
		{"ok", DeliveryDelivered, false}, {"rate", DeliveryRejected, true}, {"reject", DeliveryRejected, false}, {"mismatch", DeliveryOutcomeUnknown, false}, {"contradict", DeliveryOutcomeUnknown, false}, {"trailing", DeliveryOutcomeUnknown, false}, {"redirect", DeliveryOutcomeUnknown, false}, {"lost", DeliveryOutcomeUnknown, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			mode.Store(tc.mode)
			before := calls.Load()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			r := ch.Send(ctx, m)
			if r.State != tc.state || r.Retryable != tc.retry || !validAlertResult(r) || calls.Load() != before+1 {
				t.Fatal(r, calls.Load()-before)
			}
			if tc.mode == "ok" && r.ReceiptID != "19" {
				t.Fatal(r)
			}
			if tc.mode == "rate" && (r.RetryAfterSeconds == nil || *r.RetryAfterSeconds != 3) {
				t.Fatal(r)
			}
			raw, _ := json.Marshal(r)
			if strings.Contains(string(raw), "fixture-secret") || strings.Contains(string(raw), server.URL) {
				t.Fatal("provider secret leaked")
			}
		})
	}
	before := calls.Load()
	if err = os.WriteFile(token, []byte("999:another-fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if r := ch.Send(context.Background(), m); r.State != DeliveryNotStarted || r.Stage != "telegram.credential_identity" || calls.Load() != before {
		t.Fatal(r)
	}
}

type smtpFixtureResult struct {
	body, from, to  string
	auth, encrypted bool
	err             error
}

func smtpAlertFixture(t *testing.T, mode string, final int, disconnect bool) (SMTPAlertConfig, <-chan smtpFixtureResult, func()) {
	t.Helper()
	// Reuse Go's real fixture certificate and independently select its
	// trust anchor; no insecure TLS bypass or external SMTP service.
	certSource := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	cert := certSource.TLS.Certificates[0]
	certSource.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	password := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(password, []byte("fixture-smtp-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan smtpFixtureResult, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var observed smtpFixtureResult
		defer func() { result <- observed }()
		conn, err := ln.Accept()
		if err != nil {
			observed.err = err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		var transport net.Conn = conn
		tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
		if mode == "tls" {
			transport = tls.Server(conn, tlsCfg)
			observed.encrypted = true
		}
		tp := textproto.NewConn(transport)
		if err = tp.PrintfLine("220 fixture SMTP"); err != nil {
			observed.err = err
			return
		}
		for {
			line, e := tp.ReadLine()
			if e != nil {
				observed.err = e
				return
			}
			upper := strings.ToUpper(line)
			switch {
			case strings.HasPrefix(upper, "EHLO "):
				if mode == "starttls" && !observed.encrypted {
					err = tp.PrintfLine("250-fixture\r\n250 STARTTLS")
				} else if mode != "plain" {
					err = tp.PrintfLine("250-fixture\r\n250 AUTH PLAIN")
				} else {
					err = tp.PrintfLine("250 fixture")
				}
			case upper == "STARTTLS":
				if mode != "starttls" || observed.encrypted {
					observed.err = fmt.Errorf("unexpected starttls")
					return
				}
				if err = tp.PrintfLine("220 ready"); err != nil {
					observed.err = err
					return
				}
				tlsConn := tls.Server(conn, tlsCfg)
				if err = tlsConn.Handshake(); err != nil {
					observed.err = err
					return
				}
				observed.encrypted = true
				tp = textproto.NewConn(tlsConn)
			case strings.HasPrefix(upper, "AUTH PLAIN "):
				// Check the fixture credential without exposing it in test logs.
				auth, e := base64.StdEncoding.DecodeString(line[len("AUTH PLAIN "):])
				observed.auth = e == nil && string(auth) == "\x00fixture-user\x00fixture-smtp-secret" && observed.encrypted
				if !observed.auth {
					observed.err = fmt.Errorf("fixture authentication mismatch")
					return
				}
				err = tp.PrintfLine("235 authenticated")
			case strings.HasPrefix(upper, "MAIL FROM:"):
				observed.from = line
				err = tp.PrintfLine("250 sender")
			case strings.HasPrefix(upper, "RCPT TO:"):
				observed.to = line
				err = tp.PrintfLine("250 recipient")
			case upper == "DATA":
				if err = tp.PrintfLine("354 send"); err != nil {
					observed.err = err
					return
				}
				raw, e := io.ReadAll(tp.DotReader())
				if e != nil {
					observed.err = e
					return
				}
				observed.body = string(raw)
				if disconnect {
					return
				}
				err = tp.PrintfLine("%d fixture result", final)
				if final != 250 {
					if err != nil {
						observed.err = err
					}
					return
				}
			case upper == "QUIT":
				observed.err = tp.PrintfLine("221 bye")
				return
			default:
				observed.err = fmt.Errorf("unexpected SMTP command")
				return
			}
			if err != nil {
				observed.err = err
				return
			}
		}
	}()
	cfg := SMTPAlertConfig{Address: ln.Addr().String(), ServerName: "127.0.0.1", TLSMode: mode, From: "sender@example.test", To: "receiver@example.test", CAFile: ca}
	if mode != "plain" {
		cfg.Username = "fixture-user"
		cfg.PasswordFile = password
	}
	return cfg, result, func() { ln.Close(); <-done }
}
func TestSMTPAlertChannelEvidence(t *testing.T) {
	for _, tc := range []struct {
		mode       string
		code       int
		disconnect bool
		state      string
		retry      bool
	}{
		{"plain", 250, false, DeliveryDelivered, false}, {"tls", 250, false, DeliveryDelivered, false}, {"starttls", 250, false, DeliveryDelivered, false},
		{"plain", 450, false, DeliveryRejected, true}, {"plain", 550, false, DeliveryRejected, false}, {"plain", 250, true, DeliveryOutcomeUnknown, false},
	} {
		t.Run(fmt.Sprintf("%s-%d-%v", tc.mode, tc.code, tc.disconnect), func(t *testing.T) {
			cfg, observed, closeFixture := smtpAlertFixture(t, tc.mode, tc.code, tc.disconnect)
			defer closeFixture()
			ch, err := NewSMTPAlertChannel("smtp", cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			m := alertFixtureMessage()
			v := ch.Send(ctx, m)
			if v.State != tc.state || v.Retryable != tc.retry || !validAlertResult(v) {
				t.Fatal(v)
			}
			got := <-observed
			if got.err != nil || !strings.Contains(got.from, "<sender@example.test>") || !strings.Contains(got.to, "<receiver@example.test>") || (tc.mode != "plain" && (!got.encrypted || !got.auth)) {
				t.Fatal("fixture transcript mismatch", got.err, got.encrypted, got.auth)
			}
			// Verify actual MIME body/receipt without confusing SMTP relay
			// acceptance with mailbox delivery.
			parts := strings.SplitN(got.body, "\n\n", 2)
			if len(parts) != 2 || !strings.Contains(parts[0], "Message-ID: <"+m.ID+"@nodrix.invalid>") {
				t.Fatal("message identity missing")
			}
			raw, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, bufio.NewReader(strings.NewReader(parts[1]))))
			if err != nil || string(raw) != alertText(m) || strings.Contains(got.body, "fixture-smtp-secret") {
				t.Fatal("message body mismatch", err)
			}
		})
	}
}
