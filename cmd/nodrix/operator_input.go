package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Only repeat input or read-only validation, never dispatch or apply an operation.
func (c *operatorConsole) checked(en, fa, def string, required bool, valid func(string) bool, hintEN, hintFA string) (string, error) {
	for {
		ask := c.ask
		if required {
			ask = c.required
		}
		v, err := ask(en, fa, def)
		if err != nil || v == "" || valid(v) {
			return v, err
		}
		c.warning(hintEN, hintFA)
	}
}

func (c *operatorConsole) identifier(en, fa, def string) (string, error) {
	return c.checked(en, fa, def, true, protocol.ValidID, "Start with a letter or digit. Use A-Z, a-z, 0-9, _ or -.", "با حرف یا عدد انگلیسی شروع کنید. نویسه‌های مجاز A-Z، a-z، 0-9، _ و - هستند.")
}

func (c *operatorConsole) endpoint(en, fa, def string) (string, error) {
	return c.checked(en, fa, def, true, validListenAddress, "Use host:port, for example 127.0.0.1:7443.", "آدرس و پورت را به شکل 127.0.0.1:7443 وارد کنید.")
}

func (c *operatorConsole) field(f consoleField, def, action string) (string, error) {
	switch f.key {
	case "node", "group":
		if f.required {
			return c.identifier(f.en, f.fa, def)
		}
		return c.checked(f.en, f.fa, def, false, protocol.ValidID, "Use an ID such as edge-01 or leave empty.", "شناسه‌ای مانند edge-01 وارد کنید یا خالی بگذارید.")
	case "limit":
		return c.checked(f.en, f.fa, def, false, func(s string) bool { n, e := strconv.ParseInt(s, 0, 64); return e == nil && n >= 0 }, "Use a nonnegative integer or leave empty for the default.", "عدد صحیح نامنفی وارد کنید یا برای پیش‌فرض خالی بگذارید.")
	case "state":
		if action == "jobs" || action == "connections" {
			states := controller.BrowseStates(action)
			options := strings.Join(states, ", ")
			return c.checked(f.en, f.fa, def, false, func(v string) bool { return slices.Contains(states, v) }, "Leave empty or choose "+options, "خالی بگذارید یا انتخاب کنید "+options)
		}
	case "local", "peer":
		if action == "resource" {
			return c.checked(f.en, f.fa, def, f.required, func(v string) bool { p, err := netip.ParsePrefix(v); return err == nil && p.Addr().Is4() }, "Enter an IPv4 prefix such as 192.0.2.1/30.", "آدرس IPv4 با پیشوند مانند 192.0.2.1/30 وارد کنید.")
		}
	case "ip", "underlay_local", "underlay_peer", "source", "destination":
		if action == "resource" {
			return c.checked(f.en, f.fa, def, f.required, func(v string) bool { ip, err := netip.ParseAddr(v); return err == nil && ip.Is4() }, "Enter an IPv4 address such as 192.0.2.1.", "یک آدرس IPv4 مانند 192.0.2.1 وارد کنید.")
		}
	}
	if f.required {
		return c.required(f.en, f.fa, def)
	}
	return c.ask(f.en, f.fa, def)
}

func (c *operatorConsole) inputError(err error) {
	d := diagnostic.Describe(err)
	switch d.Class {
	case "not_found":
		c.warning("File or record not found. Check the path or ID.", "فایل یا رکورد پیدا نشد. مسیر یا شناسه را بررسی کنید.")
	case "denied":
		c.warning("Access denied. Check permissions for this operation.", "دسترسی رد شد. مجوز این عملیات را بررسی کنید.")
	case "validation", "invalid_json":
		c.warning("Check the input and format.", "مقدار و قالب ورودی را بررسی کنید.")
	default:
		c.warning("Check the selected file and permissions.", "فایل انتخاب‌شده و مجوز آن را بررسی کنید.")
	}
	fmt.Fprintln(c.out, d.String())
}

func (c *operatorConsole) readPlan(en, fa string) (localLifecyclePlan, error) {
	for {
		path, err := c.absPath(en, fa, "")
		if err != nil {
			return localLifecyclePlan{}, err
		}
		var p localLifecyclePlan
		if err = readSelectedConfig(path, &p); err == nil {
			return p, nil
		}

		c.inputError(err)
	}
}

func (c *operatorConsole) accountNumber(en, fa, def string) (string, error) {
	return c.checked(en, fa, def, true, func(v string) bool { _, err := strconv.ParseUint(v, 0, 32); return err == nil }, "Use a numeric account or group ID.", "شناسه عددی کاربر یا گروه را وارد کنید.")
}
