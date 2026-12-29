package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

// Delivery is an independent optional section. Invalid delivery
// configuration must not disable native local backup schedules.
func parseBackupDeliveryPolicies(raw json.RawMessage, schedules []controller.BackupSchedule) ([]controller.BackupDeliveryPolicy, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var configs []struct {
		Name          string   `json:"name,omitempty"`
		Paused        bool     `json:"paused,omitempty"`
		ID            string   `json:"id"`
		ScheduleID    string   `json:"schedule_id"`
		CheckInterval duration `json:"check_interval"`
		RetryInterval duration `json:"retry_interval,omitempty"`
		Timeout       duration `json:"timeout,omitempty"`
		Telegram      struct {
			BaseURL               string `json:"base_url,omitempty"`
			BotToken              string `json:"bot_token"`
			MaxDocumentBytes      uint64 `json:"max_document_bytes,omitempty"`
			PartBytes             uint64 `json:"part_bytes,omitempty"`
			CaptionLanguage       string `json:"caption_language,omitempty"`
			ChatID                string `json:"chat_id"`
			MessageThreadID       *int64 `json:"message_thread_id,omitempty"`
			DirectMessagesTopicID *int64 `json:"direct_messages_topic_id,omitempty"`
		} `json:"telegram"`
	}
	if err := decodeConfig(bytes.NewReader(raw), &configs); err != nil {
		return nil, errors.New("invalid backup_deliveries section")
	}
	catalogs := make(map[string]string, len(schedules))
	for _, s := range schedules {
		catalogs[s.ID] = s.Catalog
	}
	ids := make(map[string]bool, len(configs))
	out := make([]controller.BackupDeliveryPolicy, 0, len(configs))
	for _, c := range configs {
		if ids[c.ID] {
			return nil, errors.New("backup delivery policy IDs must identify distinct configured destinations")
		}
		p := controller.BackupDeliveryPolicy{Name: c.Name, Paused: c.Paused, ID: c.ID, ScheduleID: c.ScheduleID, Catalog: catalogs[c.ScheduleID],
			CheckInterval: time.Duration(c.CheckInterval), RetryInterval: time.Duration(c.RetryInterval), Timeout: time.Duration(c.Timeout),
			Destination: controller.TelegramBackupDestination{
				BaseURL: c.Telegram.BaseURL, BotToken: c.Telegram.BotToken, ChatID: c.Telegram.ChatID,
				MaxDocumentBytes: c.Telegram.MaxDocumentBytes, PartBytes: c.Telegram.PartBytes, CaptionLanguage: c.Telegram.CaptionLanguage,
				MessageThreadID: c.Telegram.MessageThreadID, DirectMessagesTopicID: c.Telegram.DirectMessagesTopicID,
			}}
		if _, err := p.Selection(); err != nil {
			return nil, err
		}
		out = append(out, p)
		ids[p.ID] = true
	}
	return out, nil
}
