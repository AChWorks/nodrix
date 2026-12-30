package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func (c *operatorConsole) operationSummary(action string, raw []byte) bool {
	safe := func(s string) string { return strconv.QuoteToGraphic(s) }
	switch action {
	case "jobs":
		var page controller.BrowsePage[controller.OperationSummary]
		if json.Unmarshal(raw, &page) != nil || page.Items == nil {
			return false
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
			return false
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
	return true
}

// Only summarize known read responses. Keep every confirmation, error and
// machine-readable response intact. /json uses these same bytes without a new request.
func (c *operatorConsole) readSummary(action string, raw []byte) bool {
	safe := strconv.Quote
	switch action {
	case "overview":
		var report controller.OperationalOverview
		if json.Unmarshal(raw, &report) != nil || report.AsOf.IsZero() {
			return false
		}
		fmt.Fprintln(c.out, c.tr("As of", "زمان گزارش"), report.AsOf.UTC().Format(time.RFC3339))
		counts := func(label string, items []controller.OperationalCount) {
			fmt.Fprint(c.out, label)
			if len(items) == 0 {
				fmt.Fprint(c.out, "  —")
			}
			for _, item := range items {
				fmt.Fprintf(c.out, "  %s %d", safe(item.State), item.Count)
			}
			fmt.Fprintln(c.out)
		}
		counts(c.tr("Nodes", "نودها"), report.Nodes)
		counts(c.tr("Resources", "منابع"), report.Resources)
		counts(c.tr("Operations", "عملیات"), report.Jobs)
	case "local-capabilities":
		var report evidence.CapabilityEvidence
		if json.Unmarshal(raw, &report) != nil || report.Adapters == nil || report.State == "" {
			return false
		}
		fmt.Fprintln(c.out, c.tr("Node", "نود"), safe(report.Node), report.ObservedAt.UTC().Format(time.RFC3339))
		fmt.Fprintln(c.out, c.tr("Adapter discovery", "شناسایی آداپتورها"), safe(report.State), len(report.Adapters), "/", len(report.Configured))
		if report.FailureClass != "" {
			fmt.Fprintln(c.out, safe(report.FailureClass))
		}
		for _, a := range report.Adapters {
			fmt.Fprintln(c.out, safe(a.Adapter), "·", safe(a.Qualification))
		}
	case "nodes":
		var page controller.BrowsePage[protocol.NodeInventory]
		if json.Unmarshal(raw, &page) != nil || page.Items == nil {
			return false
		}
		for _, n := range page.Items {
			state := panelText(c.lang, panelNodeState(n))
			if contact := panelNodeContact(n, page.Epoch, page.AsOf); contact != "" {
				state += " · " + panelText(c.lang, "node_contact_"+contact)
			}
			fmt.Fprintln(c.out, safe(n.Node), "·", state)
		}
		c.pageCount(len(page.Items), page.NextCursor)
	case "connections":
		var page controller.BrowsePage[controller.ConnectionSummary]
		if json.Unmarshal(raw, &page) != nil || page.Items == nil {
			return false
		}
		for _, link := range page.Items {
			state := link.RuntimeState
			if link.Retired {
				state = c.tr("retired", "بازنشسته")
			}
			fmt.Fprintln(c.out, safe(link.Name), safe(link.ID), "·", safe(strings.Join(link.Nodes, " ↔ ")), "·", safe(state))
		}
		c.pageCount(len(page.Items), page.NextCursor)
	case "jobs", "job":
		return c.operationSummary(action, raw)
	default:
		return false
	}
	return true
}

func (c *operatorConsole) pageCount(n int, cursor string) {
	fmt.Fprintln(c.out, c.tr("On this page", "تعداد این صفحه"), n)
	if cursor != "" {
		c.line("More records. See /json for the next cursor.", "ادامه دارد. نشانگر صفحه بعد در /json است.")
	}
}

func (c *operatorConsole) summaryPrompt(raw []byte) error {
	fmt.Fprintln(c.out, terminalStatusLabel(c.tr("Response received.", "پاسخ دریافت شد."), "32", c.color))
	for {
		v, err := c.ask("Enter to return · /json for details", "بازگشت با Enter · جزئیات با /json", "")
		if err != nil {
			return err
		}
		switch v {
		case "":
			return errConsoleBack
		case "/json":
			c.result(raw, nil)
			return nil
		default:
			c.warning("Press Enter or type /json.", "Enter بزنید یا /json وارد کنید.")
		}
	}
}
