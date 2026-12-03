package controller

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func validCaptionLanguage(s string) bool { return s == "" || s == "en" || s == "fa" }

func backupCaption(i BackupDeliveryIntent, part uint64) string {
	a := i.Artifact
	date := a.SnapshotAt.UTC().Format("2006-01-02 15:04:05 UTC")
	id := i.BackupID
	// Backup IDs are generated native operation IDs, not arbitrary labels.
	// Keep even malformed legacy metadata bounded and plain text.
	if !diagnostic.ValidRequestID(id) {
		id = "unknown"
	}
	var scope string
	var lines []string
	if i.CaptionLanguage == "fa" {
		switch recovery.BackupHistoryScope(a.DatabaseScope) {
		case recovery.FullDatabase:
			scope = "کامل؛ همراه با تاریخچه خام پایش"
		case recovery.WithoutTelemetryHistory:
			scope = "بدون تاریخچه خام پایش"
		default:
			scope = "محدوده ناشناخته"
		}
		lines = []string{"پشتیبان NODRIX", "زمان نسخه: " + date, "محتوا: " + scope, fmt.Sprintf("حجم کل فایل: %d B", a.Bytes), "شناسه: " + id}
		if i.Multipart != nil {
			lines = append(lines, fmt.Sprintf("بخش %d از %d", part+1, i.Multipart.Set.Count()))
		}
	} else {
		switch recovery.BackupHistoryScope(a.DatabaseScope) {
		case recovery.FullDatabase:
			scope = "Full database; includes raw telemetry history"
		case recovery.WithoutTelemetryHistory:
			scope = "Database without raw telemetry history"
		default:
			scope = "Unrecognized archive scope"
		}
		lines = []string{"NODRIX backup", "Snapshot: " + date, "Scope: " + scope, fmt.Sprintf("Total archive: %d B", a.Bytes), "ID: " + id}
		if i.Multipart != nil {
			lines = append(lines, fmt.Sprintf("Part %d of %d", part+1, i.Multipart.Set.Count()))
		}
	}
	return strings.Join(lines, "\n")
}

// Telegram's sendDocument caption maximum is 1024 characters after entity
// parsing. We send plain text without parse_mode or caption_entities.
func validBackupCaption(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= 1024
}
