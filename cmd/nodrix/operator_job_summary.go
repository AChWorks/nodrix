package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

// operationSummary is a console-only aid. The complete response is still
// printed by result and the noninteractive ops command remains unchanged.
func (c *operatorConsole) operationSummary(action string, raw []byte) {
	safe := func(s string) string { return strconv.QuoteToGraphic(s) }
	switch action {
	case "jobs":
		var page controller.BrowsePage[controller.OperationSummary]
		if json.Unmarshal(raw, &page) != nil || page.Items == nil {
			return
		}
		c.line("Operations on this page:", "عملیات این صفحه:")
		for _, job := range page.Items {
			when := c.tr("unknown", "نامشخص")
			if !job.CreatedAt.IsZero() {
				when = job.CreatedAt.UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(c.out, "%s · %s · %s / %s · %s · %s\n", safe(job.Action), safe(job.ID), safe(job.Node), safe(job.Resource), safe(job.State), when)
		}
		if page.NextCursor != "" {
			c.line("More records: use the continuation cursor in the response.", "سوابق بیشتر: از نشانگر ادامه در پاسخ استفاده کنید.")
		}
	case "job":
		var job controller.Job
		if json.Unmarshal(raw, &job) != nil || job.Command.ID == "" || job.State == "" {
			return
		}
		c.line("Recorded operation:", "عملیات ثبت‌شده:")
		fmt.Fprintf(c.out, "%s · %s · %s / %s · %s\n", safe(job.Command.Action), safe(job.Command.ID), safe(job.Command.Node), safe(job.Command.Resource.Key()), safe(job.State))
		if job.Receipt == nil {
			c.line("No Agent receipt recorded; state alone does not establish a native effect.", "رسید Agent ثبت نشده است؛ وضعیت به‌تنهایی اجرای بومی را ثابت نمی‌کند.")
		} else {
			fmt.Fprintf(c.out, "%s: %s", c.tr("Receipt", "رسید"), safe(job.Receipt.State))
			if job.Receipt.Observed != "" {
				fmt.Fprintf(c.out, " · %s", safe(job.Receipt.Observed))
			}
			fmt.Fprintln(c.out)
			if job.Receipt.Detail != "" {
				fmt.Fprintln(c.out, safe(job.Receipt.Detail))
			}
		}
	}
}
