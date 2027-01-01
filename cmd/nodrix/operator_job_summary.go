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

func jobScopeLabel(lang, scope string) string {
	parts := strings.Split(scope, ":")
	if len(parts) == 4 && parts[0] == "path-run" && (parts[2] == "a_to_b" || parts[2] == "b_to_a") && (parts[3] == "sender" || parts[3] == "receiver") {
		return panelText(lang, parts[2]) + " · " + panelText(lang, parts[3])
	}
	return ""
}

func (c *operatorConsole) operationSummary(action string, raw []byte) bool {
	safe := func(s string) string { return strconv.QuoteToGraphic(s) }
	switch action {
	case "jobs":
		var page controller.BrowsePage[controller.OperationSummary]
		if json.Unmarshal(raw, &page) != nil || page.Items == nil {
			return false
		}
		c.line("Operations on this page:", "عملیات این صفحه:")
		for i, job := range page.Items {
			fmt.Fprintf(c.out, "%d. %s · %s", i+1, safe(panelText(c.lang, job.Action)), safe(panelText(c.lang, job.State)))
			if label := jobScopeLabel(c.lang, job.Resource); label != "" {
				fmt.Fprint(c.out, " · ", label)
			}
			if job.Observed != "" {
				fmt.Fprintf(c.out, " · %s", safe(panelText(c.lang, job.Observed)))
			}
			if job.NextAction != "" {
				fmt.Fprintf(c.out, " · %s", safe(panelText(c.lang, "daily_"+job.NextAction)))
			}
			fmt.Fprintln(c.out)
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
		fmt.Fprintln(c.out, safe(panelText(c.lang, job.Command.Action)), "·", safe(panelText(c.lang, job.State)))
		fmt.Fprintf(c.out, "%s · %s · %s / %s · %s\n", safe(job.Command.Action), safe(job.Command.ID), safe(job.Command.Node), safe(job.Command.Scope()), safe(job.State))
		if label := jobScopeLabel(c.lang, job.Command.Scope()); label != "" {
			fmt.Fprintln(c.out, label)
		}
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
			if contact := nodePageContact(page, n); contact != "" {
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

func (c *operatorConsole) summaryPrompt(action string, raw []byte) error {
	var page controller.BrowsePage[controller.OperationSummary]
	if action == "jobs" {
		_ = json.Unmarshal(raw, &page)
	}
	en, fa := "Enter to return · /json for details", "بازگشت با Enter · جزئیات با /json"
	if len(page.Items) > 0 {
		en = "Row number to inspect · " + en
		fa = "شمارهٔ ردیف برای مشاهده · " + fa
	}
	fmt.Fprintln(c.out, terminalStatusLabel(c.tr("Response received.", "پاسخ دریافت شد."), "32", c.color))
	for {
		v, err := c.ask(en, fa, "")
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
			if len(page.Items) > 0 {
				i, err := consoleNumber(v)
				if err == nil && i >= 1 && i <= len(page.Items) && protocol.ValidID(page.Items[i-1].ID) {
					return c.dispatch(consoleAction{action: "job"}, []string{"-socket", c.socket, "-id", page.Items[i-1].ID}, nil)
				}
				c.warning("Choose a listed row, Enter or /json.", "شمارهٔ ردیف موجود، Enter یا /json را وارد کنید.")
				continue
			}
			c.warning("Press Enter or type /json.", "Enter بزنید یا /json وارد کنید.")
		}
	}
}
