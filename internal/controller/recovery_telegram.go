package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// TelegramBackupDestination is trusted, independently supplied configuration,
// never read from the backup or an earlier delivery record. An empty BaseURL
// selects the official API; an explicit URL supports the Local Bot API or
// a trusted proxy. The caller owns credentials, transport and context budget.
type TelegramBackupDestination struct {
	BaseURL               string `json:"-"`
	BotToken              string `json:"-"`
	ChatID                string
	MessageThreadID       *int64
	DirectMessagesTopicID *int64
	MaxDocumentBytes      uint64 `json:"-"`
	PartBytes             uint64 `json:"-"`
	CaptionLanguage       string `json:"-"`
}

// The private attempt record retains the intended destination without a
// token, raw URL path or arbitrary upstream response text.
type TelegramDestinationEvidence struct {
	Server                string `json:"server"`
	BotID                 *int64 `json:"bot_id,omitempty"`
	ChatID                string `json:"chat_id"`
	MessageThreadID       *int64 `json:"message_thread_id,omitempty"`
	DirectMessagesTopicID *int64 `json:"direct_messages_topic_id,omitempty"`
}

type TelegramDeliveryReceipt struct {
	MessageID             int64   `json:"message_id"`
	ChatID                int64   `json:"chat_id"`
	ChatUsername          string  `json:"chat_username,omitempty"`
	MessageThreadID       *int64  `json:"message_thread_id,omitempty"`
	DirectMessagesTopicID *int64  `json:"direct_messages_topic_id,omitempty"`
	FileID                string  `json:"file_id"`
	FileUniqueID          string  `json:"file_unique_id"`
	FileSize              *uint64 `json:"file_size,omitempty"`
}

type telegramDeliveryResult struct {
	State      string
	HTTPStatus int
	ErrorCode  int
	RetryAfter *int64
	Receipt    *TelegramDeliveryReceipt
}

func telegramFailure(stage, class, detail string, err error) error {
	return diagnostic.WithDetail("recovery.telegram."+stage, class, detail, err)
}

func telegramRequestBase(base, token string) (*url.URL, *int64, error) {
	if base == "" {
		base = "https://api.telegram.org"
	}
	u, err := url.Parse(base)
	if err != nil || u == nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || token == "" {
		return nil, nil, telegramFailure("destination", "configuration", "select a valid Bot API base URL and bot token", errors.New("invalid Telegram connection"))
	}
	var botID *int64
	if prefix, _, ok := strings.Cut(token, ":"); ok {
		if id, err := strconv.ParseInt(prefix, 10, 64); err == nil && id > 0 {
			botID = &id
		}
	}
	return u, botID, nil
}

func telegramRequestDestination(d TelegramBackupDestination) (string, TelegramDestinationEvidence, error) {
	if !validCaptionLanguage(d.CaptionLanguage) {
		return "", TelegramDestinationEvidence{}, telegramFailure("caption_language", "configuration", "Select en or fa for backup captions.", errors.New("invalid caption language"))
	}
	u, botID, err := telegramRequestBase(d.BaseURL, d.BotToken)
	if err != nil {
		return "", TelegramDestinationEvidence{}, err
	}
	if d.ChatID == "" {
		return "", TelegramDestinationEvidence{}, telegramFailure("destination", "configuration", "select a Telegram chat", errors.New("invalid Telegram destination"))
	}
	e := TelegramDestinationEvidence{Server: u.Scheme + "://" + u.Host, BotID: botID, ChatID: d.ChatID,
		MessageThreadID: d.MessageThreadID, DirectMessagesTopicID: d.DirectMessagesTopicID}
	return u.JoinPath("bot"+url.PathEscape(d.BotToken), "sendDocument").String(), e, nil
}

// Use only the independently configured credential-bearing origin/route.
func telegramHTTPClient(client *http.Client) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}
	transport := *client
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &transport
}

type telegramUploadDigest struct {
	n uint64
	w io.Writer
}

func (w *telegramUploadDigest) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	w.n += uint64(n)
	return n, err
}

// A RoundTripper may return an early response while its write goroutine
// still owns the request body. Close synchronizes with any in-progress
// read and prevents later file access before the caller inspects digest
// evidence or closes the source descriptor.
type telegramUploadBody struct {
	mu     sync.Mutex
	reader io.Reader
	closed bool
}

func (b *telegramUploadBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0, os.ErrClosed
	}
	return b.reader.Read(p)
}
func (b *telegramUploadBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	return nil
}

// telegramAcknowledgementState evaluates evidence shared by live responses
// and durable completions. A Message and explicit API failure evidence
// cannot establish either a successful delivery or a definitive rejection.
// The transport additionally checks the declared ok flag, upload identity
// and receipt binding; the persisted state represents that declaration.
func telegramAcknowledgementState(status, code int, retryAfter *int64, messageEvidence bool) string {
	httpSuccess := status >= 200 && status < 300
	if messageEvidence {
		if httpSuccess && code == 0 && retryAfter == nil {
			return DeliveryDelivered
		}
		return DeliveryOutcomeUnknown
	}
	if code >= 400 && code < 500 && (httpSuccess || (status >= 400 && status < 500)) {
		return DeliveryRejected
	}
	return DeliveryOutcomeUnknown
}
func telegramReceiptMatches(d TelegramDestinationEvidence, a BackupArtifact, r *TelegramDeliveryReceipt) bool {
	if r == nil || r.MessageID <= 0 || r.ChatID == 0 || r.FileID == "" || r.FileUniqueID == "" ||
		(r.FileSize != nil && *r.FileSize != a.Bytes) {
		return false
	}
	if selected, err := strconv.ParseInt(d.ChatID, 10, 64); err == nil && selected != r.ChatID {
		return false
	}
	// Optional acknowledgement fields remain absent when not returned;
	// an explicit conflicting username or topic is not a matching receipt.
	if strings.HasPrefix(d.ChatID, "@") && r.ChatUsername != "" &&
		!strings.EqualFold(strings.TrimPrefix(d.ChatID, "@"), r.ChatUsername) {
		return false
	}
	if d.MessageThreadID != nil && r.MessageThreadID != nil && *d.MessageThreadID != *r.MessageThreadID {
		return false
	}
	if d.DirectMessagesTopicID != nil && r.DirectMessagesTopicID != nil && *d.DirectMessagesTopicID != *r.DirectMessagesTopicID {
		return false
	}
	return true
}

// sendTelegramBackup streams the actual opened, verified ordinary ZIP,
// using standard multipart/sendDocument. No arbitrary application size
// ceiling, buffering the file, redirect or retry. Multipart callers use
// this same executor for each independently verified ZIP envelope.
// The caller supplies the independently selected destination and has
// already persisted the intent; after invocation a missing trustworthy
// acknowledgement is uncertain, not proof that Telegram did not send.
func sendTelegramBackup(ctx context.Context, client *http.Client, endpoint string, d TelegramDestinationEvidence, file *os.File, artifact BackupArtifact, filename, caption string) (r telegramDeliveryResult, err error) {
	r.State = DeliveryNotStarted
	var framing bytes.Buffer
	w := multipart.NewWriter(&framing)
	if err := w.WriteField("chat_id", d.ChatID); err != nil {
		return r, diagnostic.Wrap("recovery.telegram.form", err)
	}
	if d.MessageThreadID != nil {
		if err := w.WriteField("message_thread_id", strconv.FormatInt(*d.MessageThreadID, 10)); err != nil {
			return r, diagnostic.Wrap("recovery.telegram.form", err)
		}
	}
	if d.DirectMessagesTopicID != nil {
		if err := w.WriteField("direct_messages_topic_id", strconv.FormatInt(*d.DirectMessagesTopicID, 10)); err != nil {
			return r, diagnostic.Wrap("recovery.telegram.form", err)
		}
	}
	if !validBackupCaption(caption) {
		return r, telegramFailure("caption", "validation", "Invalid document caption.", errors.New("invalid caption"))
	}
	if err := w.WriteField("caption", caption); err != nil {
		return r, diagnostic.Wrap("recovery.telegram.form", err)
	}
	if _, err := w.CreateFormFile("document", filename); err != nil {
		return r, diagnostic.Wrap("recovery.telegram.form", err)
	}
	prefix := framing.Len()
	if err := w.Close(); err != nil {
		return r, diagnostic.Wrap("recovery.telegram.form", err)
	}
	frame := framing.Bytes()
	h := sha256.New()
	counted := &telegramUploadDigest{w: h}
	// The fixed-size section and receipt bind the uploaded generation.
	// The stable protected descriptor obligation extends through upload.
	source := io.NewSectionReader(file, 0, int64(artifact.Bytes))
	body := &telegramUploadBody{reader: io.MultiReader(bytes.NewReader(frame[:prefix]), io.TeeReader(source, counted), bytes.NewReader(frame[prefix:]))}
	defer body.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return r, diagnostic.Wrap("recovery.telegram.request", err)
	}
	if artifact.Bytes <= uint64(math.MaxInt64)-uint64(len(frame)) {
		req.ContentLength = int64(artifact.Bytes) + int64(len(frame))
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	transport := telegramHTTPClient(client)
	if err := ctx.Err(); err != nil {
		return r, diagnostic.Wrap("recovery.telegram.send", err)
	}
	r.State = DeliveryOutcomeUnknown
	resp, err := transport.Do(req)
	// The client may close a body asynchronously. Our idempotent close
	// establishes that the source/digest cannot still be read.
	body.Close()
	if err != nil {
		return r, diagnostic.Wrap("recovery.telegram.send", err)
	}
	defer resp.Body.Close()
	r.HTTPStatus = resp.StatusCode
	var payload struct {
		OK         *bool `json:"ok"`
		ErrorCode  int   `json:"error_code"`
		Parameters struct {
			RetryAfter *int64 `json:"retry_after"`
		} `json:"parameters"`
		Result struct {
			MessageID           int64  `json:"message_id"`
			MessageThreadID     *int64 `json:"message_thread_id"`
			DirectMessagesTopic *struct {
				TopicID int64 `json:"topic_id"`
			} `json:"direct_messages_topic"`
			Chat struct {
				ID       int64  `json:"id"`
				Username string `json:"username"`
			} `json:"chat"`
			Document struct {
				FileID       string  `json:"file_id"`
				FileUniqueID string  `json:"file_unique_id"`
				FileSize     *uint64 `json:"file_size"`
			} `json:"document"`
		} `json:"result"`
	}
	decoder := json.NewDecoder(resp.Body)
	if err := decoder.Decode(&payload); err != nil {
		return r, telegramFailure("response", "delivery_unknown", "Bot API response could not be interpreted; inspect before retrying", err)
	}
	// Preserve numeric observations even when later evidence cannot
	// establish a terminal outcome. Raw provider text remains private.
	r.ErrorCode = payload.ErrorCode
	if payload.Parameters.RetryAfter != nil && *payload.Parameters.RetryAfter >= 0 {
		r.RetryAfter = payload.Parameters.RetryAfter
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return r, telegramFailure("response", "delivery_unknown", "Bot API response has unexpected trailing data; inspect before retrying", errors.New("invalid response framing"))
	}
	ack := payload.Result
	receipt := &TelegramDeliveryReceipt{MessageID: ack.MessageID, ChatID: ack.Chat.ID, ChatUsername: ack.Chat.Username,
		MessageThreadID: ack.MessageThreadID, FileID: ack.Document.FileID,
		FileUniqueID: ack.Document.FileUniqueID, FileSize: ack.Document.FileSize}
	if ack.DirectMessagesTopic != nil {
		receipt.DirectMessagesTopicID = &ack.DirectMessagesTopic.TopicID
	}
	// An absent/null/empty result is not Message evidence. Even a
	// partial nonempty receipt accompanying ok=false is contradictory:
	// a failed binding is not proof that no remote effect occurred.
	state := telegramAcknowledgementState(r.HTTPStatus, r.ErrorCode, r.RetryAfter, *receipt != (TelegramDeliveryReceipt{}))
	if payload.OK != nil && !*payload.OK && state == DeliveryRejected {
		r.State = DeliveryRejected
		return r, telegramFailure("rejected", "telegram_rejected", "Bot API rejected the document; inspect status/error code and any retry-after", errors.New("Bot API rejection"))
	}
	if payload.OK == nil || !*payload.OK || state != DeliveryDelivered {
		return r, telegramFailure("response", "delivery_unknown", "Bot API response is incomplete or contradictory; inspect before retrying", errors.New("unconfirmed Bot API response"))
	}
	if counted.n != artifact.Bytes || hex.EncodeToString(h.Sum(nil)) != artifact.SHA256 || !telegramReceiptMatches(d, artifact, receipt) {
		return r, telegramFailure("acknowledgement", "delivery_unknown", "acknowledgement or streamed artifact identity is incomplete or differs; inspect before retrying", errors.New("unconfirmed document receipt"))
	}
	r.State = DeliveryDelivered
	r.Receipt = receipt
	return r, nil
}
