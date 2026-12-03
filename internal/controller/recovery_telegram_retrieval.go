package controller

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

// Source credentials/route are independently supplied, never selected by
// the delivery receipt or archive. LocalFile is an optional independently
// selected local mapping of a Local Bot API absolute path.
type TelegramBackupSource struct {
	BaseURL   string `json:"-"`
	BotToken  string `json:"-"`
	LocalFile string `json:"-"`
}

// A trusted caller may select a file ID alone, or bind retrieval to an
// independently accepted prior acknowledgement and exact archive identity.
type TelegramBackupFile struct {
	FileID       string `json:"-"`
	FileUniqueID string `json:"-"`
	Artifact     *BackupArtifact
}

func TelegramFileFromDelivery(entry BackupDeliveryEntry) (TelegramBackupFile, error) {
	if entry.State != DeliveryDelivered || entry.Intent == nil || entry.Intent.Multipart != nil || entry.Completion == nil || entry.Completion.State != DeliveryDelivered ||
		!validDeliveryIntent(*entry.Intent, entry.BackupID, entry.ID) ||
		!validDeliveryCompletion(*entry.Completion, entry.ID, entry.Intent) {
		return TelegramBackupFile{}, deliveryInvalid("a valid acknowledged delivery is required to derive the received file identity")
	}
	a := entry.Intent.Artifact
	return TelegramBackupFile{FileID: entry.Completion.Receipt.FileID, FileUniqueID: entry.Completion.Receipt.FileUniqueID, Artifact: &a}, nil
}

type TelegramRetrievalResult struct {
	LookupHTTPStatus   int    `json:"lookup_http_status,omitempty"`
	ErrorCode          int    `json:"error_code,omitempty"`
	RetryAfter         *int64 `json:"retry_after_seconds,omitempty"`
	DownloadHTTPStatus int    `json:"download_http_status,omitempty"`
	LocalPathAvailable bool   `json:"local_path_available,omitempty"`
	// The private provider path is available only to the trusted caller;
	// it never selects a local file or enters serialized diagnostics.
	LocalPath       string          `json:"-"`
	Artifact        *BackupArtifact `json:"artifact,omitempty"`
	MatchedExpected bool            `json:"matched_expected"`
}

// RetrieveTelegramBackup explicitly gets a file from the chosen Bot API.
// It does not replay a send, alter a catalog, restore a database, follow
// an archived URL/path, or activate a Controller. The output is the
// ordinary verified ZIP with the existing private no-replace publication.
func RetrieveTelegramBackup(ctx context.Context, source TelegramBackupSource, file TelegramBackupFile, destination string, client *http.Client) (out TelegramRetrievalResult, err error) {
	if file.FileID == "" || destination == "" || (file.Artifact != nil && !validBackupArtifact(file.Artifact)) {
		return out, deliveryInvalid("explicit Telegram file, valid optional expected artifact and destination required")
	}
	base, _, err := telegramRequestBase(source.BaseURL, source.BotToken)
	if err != nil {
		return out, err
	}
	transport := telegramHTTPClient(client)
	method := base.JoinPath("bot"+url.PathEscape(source.BotToken), "getFile")
	form := url.Values{"file_id": {file.FileID}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, method.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return out, diagnostic.Wrap("recovery.telegram.get_file_request", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := transport.Do(req)
	if err != nil {
		return out, diagnostic.Wrap("recovery.telegram.get_file", err)
	}
	out.LookupHTTPStatus = resp.StatusCode
	var payload struct {
		OK         *bool `json:"ok"`
		ErrorCode  int   `json:"error_code"`
		Parameters struct {
			RetryAfter *int64 `json:"retry_after"`
		} `json:"parameters"`
		Result struct {
			FileID       string  `json:"file_id"`
			FileUniqueID string  `json:"file_unique_id"`
			FileSize     *uint64 `json:"file_size"`
			FilePath     string  `json:"file_path"`
		} `json:"result"`
	}
	decoder := json.NewDecoder(resp.Body)
	decodeErr := decoder.Decode(&payload)
	if decodeErr == nil {
		var extra any
		if e := decoder.Decode(&extra); e != io.EOF {
			decodeErr = errors.New("unexpected trailing Bot API response data")
		}
	}
	resp.Body.Close()
	out.ErrorCode = payload.ErrorCode
	if payload.Parameters.RetryAfter != nil && *payload.Parameters.RetryAfter >= 0 {
		out.RetryAfter = payload.Parameters.RetryAfter
	}
	if decodeErr != nil {
		return out, telegramFailure("get_file_response", "provider_response", "Bot API file lookup could not be interpreted; inspect status", decodeErr)
	}
	if out.LookupHTTPStatus < 200 || out.LookupHTTPStatus >= 300 || payload.OK == nil || !*payload.OK ||
		out.ErrorCode != 0 || out.RetryAfter != nil {
		return out, telegramFailure("get_file_response", "provider_response", "Bot API did not confirm file availability; inspect status/error code and any retry-after", errors.New("file lookup unsuccessful"))
	}
	selected := payload.Result
	if selected.FileID == "" || selected.FileUniqueID == "" ||
		(file.FileUniqueID != "" && selected.FileUniqueID != file.FileUniqueID) ||
		(file.Artifact != nil && selected.FileSize != nil && *selected.FileSize != file.Artifact.Bytes) {
		return out, telegramFailure("get_file_identity", "conflict", "Bot API file identity differs from the selection", errors.New("unconfirmed file identity"))
	}
	if selected.FilePath == "" {
		return out, telegramFailure("get_file_path", "provider_response", "Bot API did not provide a downloadable file path", errors.New("missing file path"))
	}
	expected := recovery.ArchiveExpectation{Bytes: selected.FileSize}
	if file.Artifact != nil {
		expected.Bytes = &file.Artifact.Bytes
		expected.SHA256 = file.Artifact.SHA256
	}
	var body io.ReadCloser
	if filepath.IsAbs(selected.FilePath) {
		out.LocalPathAvailable, out.LocalPath = true, selected.FilePath
		if source.LocalFile == "" {
			return out, telegramFailure("local_file", "configuration", "Local Bot API returned a server-local path; select an accessible local copy independently or use a compatible download route", errors.New("local file selection required"))
		}
		f, err := os.OpenFile(source.LocalFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return out, diagnostic.Wrap("recovery.telegram.open_local_file", err)
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			f.Close()
			if err == nil {
				err = errors.New("selected local file is not regular")
			}
			return out, diagnostic.Wrap("recovery.telegram.local_file", err)
		}
		body = f
	} else {
		// A provider supplies relative file path segments, not a URL,
		// destination host, query or permission to traverse the API route.
		parts := strings.Split(selected.FilePath, "/")
		path := []string{"file", "bot" + url.PathEscape(source.BotToken)}
		for _, part := range parts {
			if part == "" || part == "." || part == ".." || strings.Contains(part, "\\") {
				return out, telegramFailure("get_file_path", "provider_response", "Bot API returned an invalid relative file path", errors.New("invalid file path"))
			}
			path = append(path, url.PathEscape(part))
		}
		u := base.JoinPath(path...)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return out, diagnostic.Wrap("recovery.telegram.download_request", err)
		}
		resp, err := transport.Do(req)
		if err != nil {
			return out, diagnostic.Wrap("recovery.telegram.download", err)
		}
		out.DownloadHTTPStatus = resp.StatusCode
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			resp.Body.Close()
			return out, telegramFailure("download", "provider_response", "Bot API file download unsuccessful; inspect status or select a compatible route", errors.New("download unsuccessful"))
		}
		body = resp.Body
	}
	defer body.Close()
	r, err := recovery.ReceiveArchive(ctx, destination, body, expected, func(r recovery.ArchiveReceipt) error {
		if file.Artifact != nil && artifactSummary(r) != *file.Artifact {
			return deliveryInvalid("retrieved archive metadata differs from the independently accepted artifact")
		}
		return nil
	})
	if r.Bytes != 0 {
		a := artifactSummary(r)
		out.Artifact = &a
		out.MatchedExpected = file.Artifact != nil
	}
	return out, err
}
