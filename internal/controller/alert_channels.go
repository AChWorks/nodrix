package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

func alertChannelError() error {
	return errors.New("invalid alert channel configuration; check independently selected endpoint, recipient and credential reference")
}
func alertSecret(path string) (string, error) {
	// Read the explicitly configured local credential, never a value from
	// an incident, delivery row or remote response. Never return file or
	// credential content in the diagnostic.
	if path == "" {
		return "", alertChannelError()
	}
	initial, err := os.Stat(path)
	if err != nil || !initial.Mode().IsRegular() {
		return "", alertChannelError()
	}
	f, err := os.Open(path)
	if err != nil {
		return "", alertChannelError()
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() {
		return "", alertChannelError()
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return "", alertChannelError()
	}
	value := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if value == "" || strings.ContainsAny(value, "\r\n\x00") {
		return "", alertChannelError()
	}
	return value, nil
}
func alertText(m AlertMessage) string {
	if m.Event == "test" {
		return fmt.Sprintf("NODRIX notification test\nEpoch: %s\nAt: %s\nDelivery: %s", m.Epoch, m.ObservedAt.UTC().Format(time.RFC3339Nano), m.ID)
	}
	if m.Path != nil {
		p := m.Path
		detail := ""
		if p.Samples > 0 {
			detail = fmt.Sprintf("\n%s %s", p.Method, p.Outcome)
			if p.HTTPStatus != 0 {
				detail += fmt.Sprintf(" HTTP %d", p.HTTPStatus)
			}
			detail += fmt.Sprintf(" · %d samples · last %s", p.Samples, p.MeasuredAt.UTC().Format(time.RFC3339Nano))
		}
		return fmt.Sprintf("NODRIX path response: %s [%s]\n%s %s @%d\nFrom: %s / %s%s\nReason: %s\nEvaluated: %s\nIncident: %s · event %d\nDelivery: %s", m.Event, m.Severity, p.Connection.Kind, p.Connection.ID, p.Connection.Revision, m.Node, m.Resource, detail, m.Reason, m.ObservedAt.UTC().Format(time.RFC3339Nano), m.Incident, m.Sequence, m.ID)
	}
	return fmt.Sprintf("NODRIX scoped probe: %s [%s]\nNode: %s\nResource: %s\nPolicy: %s / %s\nReason: %s\nObserved: %s\nIncident: %s\nEvent: %d\nDelivery: %s", m.Event, m.Severity, m.Node, m.Resource, m.Policy, m.Revision, m.Reason, m.ObservedAt.UTC().Format(time.RFC3339Nano), m.Incident, m.Sequence, m.ID)
}

type TelegramAlertConfig struct {
	BaseURL               string `json:"base_url,omitempty"`
	BotID                 int64  `json:"bot_id"`
	TokenFile             string `json:"token_file"`
	ChatID                string `json:"chat_id"`
	MessageThreadID       *int64 `json:"message_thread_id,omitempty"`
	DirectMessagesTopicID *int64 `json:"direct_messages_topic_id,omitempty"`
}
type telegramAlertChannel struct {
	config      TelegramAlertConfig
	destination AlertDestination
	client      *http.Client
}

func NewTelegramAlertChannel(id string, c TelegramAlertConfig, client *http.Client) (AlertChannel, error) {
	u, _, err := telegramRequestBase(c.BaseURL, strconv.FormatInt(c.BotID, 10)+":placeholder")
	if err != nil || !incidentText(id) || c.BotID <= 0 || c.TokenFile == "" || !incidentText(c.ChatID) || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, alertChannelError()
	}
	if n, e := strconv.ParseInt(c.ChatID, 10, 64); (e != nil && !strings.HasPrefix(c.ChatID, "@")) || (e == nil && n == 0) {
		return nil, alertChannelError()
	}
	// A token rotation for the same bot does not change destination. The
	// exact endpoint, bot identity, recipient and topics bind the queue.
	c.BaseURL = u.String()
	if c.MessageThreadID != nil {
		v := *c.MessageThreadID
		c.MessageThreadID = &v
	}
	if c.DirectMessagesTopicID != nil {
		v := *c.DirectMessagesTopicID
		c.DirectMessagesTopicID = &v
	}
	key := alertDigest(struct {
		Kind, Base, Chat string
		Bot              int64
		Thread, Topic    *int64
	}{"telegram", c.BaseURL, c.ChatID, c.BotID, c.MessageThreadID, c.DirectMessagesTopicID})
	return &telegramAlertChannel{config: c, destination: AlertDestination{ID: id, Kind: "telegram", Key: key}, client: telegramHTTPClient(client)}, nil
}
func (c *telegramAlertChannel) Destination() AlertDestination { return c.destination }
func (c *telegramAlertChannel) Send(ctx context.Context, m AlertMessage) AlertSendResult {
	return c.sendText(ctx, telegramText(m))
}
func (c *telegramAlertChannel) sendText(ctx context.Context, text string) AlertSendResult {
	before := func(stage string, retry bool) AlertSendResult {
		return AlertSendResult{State: DeliveryNotStarted, Stage: stage, Retryable: retry}
	}
	token, err := alertSecret(c.config.TokenFile)
	if err != nil {
		return before("telegram.credential_unavailable", false)
	}
	u, bot, err := telegramRequestBase(c.config.BaseURL, token)
	if err != nil || bot == nil || *bot != c.config.BotID {
		return before("telegram.credential_identity", false)
	}
	fields := struct {
		Chat   string `json:"chat_id"`
		Text   string `json:"text"`
		Thread *int64 `json:"message_thread_id,omitempty"`
		Topic  *int64 `json:"direct_messages_topic_id,omitempty"`
	}{c.config.ChatID, text, c.config.MessageThreadID, c.config.DirectMessagesTopicID}
	raw, err := json.Marshal(fields)
	if err != nil {
		return before("telegram.encode", false)
	}
	endpoint := u.JoinPath("bot"+url.PathEscape(token), "sendMessage").String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return before("telegram.request", false)
	}
	req.Header.Set("Content-Type", "application/json")
	if ctx.Err() != nil {
		return before("telegram.canceled_before_send", true)
	}
	r := AlertSendResult{State: DeliveryOutcomeUnknown, Stage: "telegram.response_unknown"}
	resp, err := c.client.Do(req)
	if err != nil {
		r.Stage = "telegram.transport_unknown"
		return r
	}
	defer resp.Body.Close()
	r.HTTPStatus = resp.StatusCode
	var v struct {
		OK         *bool `json:"ok"`
		ErrorCode  int   `json:"error_code"`
		Parameters struct {
			RetryAfter *int64 `json:"retry_after"`
		} `json:"parameters"`
		Result *struct {
			MessageID           int64  `json:"message_id"`
			MessageThreadID     *int64 `json:"message_thread_id"`
			DirectMessagesTopic *struct {
				TopicID int64 `json:"topic_id"`
			} `json:"direct_messages_topic"`
			Chat struct {
				ID       int64  `json:"id"`
				Username string `json:"username"`
			} `json:"chat"`
		} `json:"result"`
	}
	dec := json.NewDecoder(resp.Body)
	if dec.Decode(&v) != nil {
		return r
	}
	r.ProviderCode = v.ErrorCode
	var extra any
	if dec.Decode(&extra) != io.EOF || v.OK == nil || (v.Parameters.RetryAfter != nil && *v.Parameters.RetryAfter < 0) {
		return r
	}
	state := telegramAcknowledgementState(r.HTTPStatus, r.ProviderCode, v.Parameters.RetryAfter, v.Result != nil)
	if !*v.OK && state == DeliveryRejected {
		r.State, r.Stage = DeliveryRejected, "telegram.rejected"
		r.Retryable = r.ProviderCode == http.StatusTooManyRequests
		if r.Retryable {
			r.RetryAfterSeconds = v.Parameters.RetryAfter
		}
		return r
	}
	if !*v.OK || state != DeliveryDelivered || v.Result == nil || v.Result.MessageID <= 0 || v.Result.Chat.ID == 0 {
		return r
	}
	ack := v.Result
	if n, e := strconv.ParseInt(c.config.ChatID, 10, 64); e == nil && n != ack.Chat.ID {
		return r
	}
	if strings.HasPrefix(c.config.ChatID, "@") && !strings.EqualFold(strings.TrimPrefix(c.config.ChatID, "@"), ack.Chat.Username) {
		return r
	}
	if c.config.MessageThreadID != nil && ack.MessageThreadID != nil && *c.config.MessageThreadID != *ack.MessageThreadID {
		return r
	}
	if c.config.DirectMessagesTopicID != nil && ack.DirectMessagesTopic != nil && *c.config.DirectMessagesTopicID != ack.DirectMessagesTopic.TopicID {
		return r
	}
	r.State, r.Stage, r.ReceiptID = DeliveryDelivered, "telegram.accepted", strconv.FormatInt(ack.MessageID, 10)
	return r
}

type SMTPAlertConfig struct {
	Address      string `json:"address"`
	ServerName   string `json:"server_name,omitempty"`
	TLSMode      string `json:"tls_mode"` // tls, starttls, or explicitly selected plain relay
	CAFile       string `json:"ca_file,omitempty"`
	HelloName    string `json:"hello_name,omitempty"`
	From         string `json:"from"`
	To           string `json:"to"`
	Username     string `json:"username,omitempty"`
	PasswordFile string `json:"password_file,omitempty"`
}
type smtpAlertChannel struct {
	config      SMTPAlertConfig
	destination AlertDestination
}

func NewSMTPAlertChannel(id string, c SMTPAlertConfig) (AlertChannel, error) {
	host, port, err := net.SplitHostPort(c.Address)
	from, e1 := mail.ParseAddress(c.From)
	to, e2 := mail.ParseAddress(c.To)
	if err != nil || host == "" || port == "" || e1 != nil || e2 != nil || !incidentText(id) || (c.TLSMode != "tls" && c.TLSMode != "starttls" && c.TLSMode != "plain") ||
		(c.Username == "") != (c.PasswordFile == "") || strings.ContainsAny(c.HelloName, "\r\n") || strings.ContainsAny(c.Username, "\r\n\x00") {
		return nil, alertChannelError()
	}
	if c.ServerName == "" {
		c.ServerName = host
	}
	c.From, c.To = from.Address, to.Address
	key := alertDigest(struct{ Kind, Address, Server, TLS, From, To, Username string }{"smtp", c.Address, c.ServerName, c.TLSMode, c.From, c.To, c.Username})
	return &smtpAlertChannel{config: c, destination: AlertDestination{ID: id, Kind: "smtp", Key: key}}, nil
}
func (c *smtpAlertChannel) Destination() AlertDestination { return c.destination }
func smtpAlertFailure(stage string, err error, afterData bool) AlertSendResult {
	r := AlertSendResult{State: DeliveryNotStarted, Stage: stage, Retryable: true}
	var p *textproto.Error
	if errors.As(err, &p) && p.Code >= 400 && p.Code < 600 {
		r.State, r.ProviderCode, r.Retryable = DeliveryRejected, p.Code, p.Code < 500
		return r
	}
	if afterData {
		r.State, r.Retryable = DeliveryOutcomeUnknown, false
	}
	return r
}
func smtpAlertBody(c SMTPAlertConfig, m AlertMessage) string {
	subject := "NODRIX " + m.Event
	if m.Severity != "" {
		subject += " [" + m.Severity + "]"
	}
	// Encoding all body bytes prevents header injection and supports
	// localized identifiers without depending on a relay's 8BITMIME.
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@nodrix.invalid>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n", (&mail.Address{Address: c.From}).String(), (&mail.Address{Address: c.To}).String(), mime.QEncoding.Encode("UTF-8", subject), m.ObservedAt.UTC().Format(time.RFC1123Z), m.ID)
	encoded := base64.StdEncoding.EncodeToString([]byte(alertText(m)))
	for len(encoded) > 0 {
		n := min(76, len(encoded))
		b.WriteString(encoded[:n])
		b.WriteString("\r\n")
		encoded = encoded[n:]
	}
	return b.String()
}
func (c *smtpAlertChannel) Send(ctx context.Context, m AlertMessage) AlertSendResult {
	cfg := c.config
	tlsConfig := &tls.Config{ServerName: cfg.ServerName, MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			return AlertSendResult{State: DeliveryNotStarted, Stage: "smtp.ca_unavailable"}
		}
		tlsConfig.RootCAs = pool
	}
	var password string
	if cfg.PasswordFile != "" {
		var err error
		password, err = alertSecret(cfg.PasswordFile)
		if err != nil {
			return AlertSendResult{State: DeliveryNotStarted, Stage: "smtp.credential_unavailable"}
		}
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", cfg.Address)
	if err != nil {
		return smtpAlertFailure("smtp.connect", err, false)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err = conn.SetDeadline(deadline); err != nil {
			return smtpAlertFailure("smtp.deadline", err, false)
		}
	}
	var transport net.Conn = conn
	if cfg.TLSMode == "tls" {
		secured := tls.Client(conn, tlsConfig)
		if err = secured.HandshakeContext(ctx); err != nil {
			return smtpAlertFailure("smtp.tls", err, false)
		}
		transport = secured
	}
	cl, err := smtp.NewClient(transport, cfg.ServerName)
	if err != nil {
		return smtpAlertFailure("smtp.greeting", err, false)
	}
	defer cl.Close()
	if cfg.HelloName != "" {
		if err = cl.Hello(cfg.HelloName); err != nil {
			return smtpAlertFailure("smtp.hello", err, false)
		}
	}
	if cfg.TLSMode == "starttls" {
		if err = cl.StartTLS(tlsConfig); err != nil {
			return smtpAlertFailure("smtp.starttls", err, false)
		}
	}
	if cfg.Username != "" {
		if err = cl.Auth(smtp.PlainAuth("", cfg.Username, password, cfg.ServerName)); err != nil {
			return smtpAlertFailure("smtp.auth", err, false)
		}
	}
	if err = cl.Mail(cfg.From); err != nil {
		return smtpAlertFailure("smtp.mail", err, false)
	}
	if err = cl.Rcpt(cfg.To); err != nil {
		return smtpAlertFailure("smtp.recipient", err, false)
	}
	body, err := cl.Data()
	if err != nil {
		return smtpAlertFailure("smtp.data_admission", err, false)
	}
	if _, err = io.WriteString(body, smtpAlertBody(cfg, m)); err != nil {
		return smtpAlertFailure("smtp.data_write", err, true)
	}
	if err = body.Close(); err != nil {
		return smtpAlertFailure("smtp.data_ack", err, true)
	}
	// The relay accepted DATA; this does not prove mailbox delivery.
	// QUIT failure cannot undo that acknowledgement.
	_ = cl.Quit()
	return AlertSendResult{State: DeliveryDelivered, Stage: "smtp.relay_accepted", ReceiptID: "<" + m.ID + "@nodrix.invalid>", ProviderCode: 250}
}
