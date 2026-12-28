package main

import (
	"bytes"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestConnectionRowActions(t *testing.T) {
	for _, tc := range []struct {
		transfer, kind string
		fields         []string
	}{
		{"backhaul:tcp", "mapping", backhaulMappingFields},
		{"frp", "proxy", []string{"proxy_name", "proxy_protocol", "proxy_backend", "proxy_port"}},
		{"frp", "range", frpPortFields},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			v := url.Values{"transfer": {tc.transfer}, "name": {"keep this"}}
			for _, field := range tc.fields {
				v[field] = []string{field + "-first", field + "-second"}
			}
			if err := editConnectionRows(v, tc.kind+":add"); err != nil {
				t.Fatal(err)
			}
			for _, field := range tc.fields {
				if len(v[field]) != 3 || v[field][0] != field+"-first" || v[field][1] != field+"-second" {
					t.Fatal("add changed submitted rows", v)
				}
			}
			if err := editConnectionRows(v, tc.kind+":remove:0"); err != nil {
				t.Fatal(err)
			}
			for _, field := range tc.fields {
				if len(v[field]) != 2 || v[field][0] != field+"-second" {
					t.Fatal("remove changed another row", v)
				}
			}
			if tc.kind == "proxy" && v["proxy_protocol"][1] != "tcp" {
				t.Fatal("new proxy must retain native default")
			}
			before := v.Encode()
			for _, action := range []string{tc.kind + ":remove:-1", tc.kind + ":remove:99", tc.kind + ":add:0", "other:add"} {
				if editConnectionRows(v, action) == nil || v.Encode() != before {
					t.Fatal("invalid action changed draft", action, v)
				}
			}
			v[tc.fields[0]] = append(v[tc.fields[0]], "unaligned")
			before = v.Encode()
			if editConnectionRows(v, tc.kind+":add") == nil || v.Encode() != before {
				t.Fatal("misaligned rows were silently changed")
			}
		})
	}
}

func TestConnectionImplicitSubmitAndNoScriptControls(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, human := range []bool{false, true} {
		for _, lang := range []string{"en", "fa"} {
			for _, transfer := range []string{"backhaul:tcp", "frp"} {
				v := connectionFixtureForm()
				v.Set("transfer", transfer)
				page := panelPage{Page: "connection_new", Lang: lang, Human: human, CSRF: "csrf", Ops: &panelOperations{ConnectionDraft: newPanelConnectionDraft(v)}}
				if human {
					page.HumanView = &panelHumanView{CanConnectionNew: true, Selected: &controller.HumanAccount{ID: "fixture"}}
				}
				var out bytes.Buffer
				if err := tpl.ExecuteTemplate(&out, "panel.html", page); err != nil {
					t.Fatal(err)
				}
				body := out.String()
				start := strings.Index(body, `class="connection-draft busy-form"`)
				if start < 0 {
					t.Fatal("configured form missing")
				}
				body = body[start : strings.Index(body[start:], "</form>")+start]
				first := strings.Index(body, `<button type="submit" hidden>`)
				reconfigure := strings.Index(body, `formaction=`)
				if first < 0 || reconfigure < first {
					t.Fatal("implicit submit does not precede reconfigure")
				}
				kind := "mapping"
				if transfer == "frp" {
					kind = "proxy"
				}
				for _, action := range []string{kind + ":add", kind + ":remove:0"} {
					if !strings.Contains(body, `name="row_action" value="`+action+`" formnovalidate`) {
						t.Fatal("missing no-script action", action)
					}
				}
				if !strings.Contains(body, "<noscript>") || !reflect.DeepEqual(v["entry"], []string{"192.0.2.11:19942"}) {
					t.Fatal("no-script fallback missing or draft mutated")
				}
			}
		}
	}
}
