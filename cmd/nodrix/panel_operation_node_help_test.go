package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestNativeOperationNodeHelpSSR(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, engine := range nativeOperationEngines() {
			t.Run(lang+"/"+engine, func(t *testing.T) {
				v := operationalTemplateFixture(lang, "operation_new")
				v.Ops.Prepared = nil
				v.Ops.Engine = engine
				v.Ops.Form["node"] = "fixture-node"
				var out bytes.Buffer
				if err := tpl.ExecuteTemplate(&out, "panel.html", v); err != nil {
					t.Fatal(err)
				}
				body := out.String()
				start := strings.Index(body, `<div class="field-group"><div class="field" data-node-picker`)
				if start < 0 {
					t.Fatal("node picker is not in a field group")
				}
				group := body[start:]
				end := strings.Index(group, `</small></div>`)
				if end < 0 {
					t.Fatal("node help is not in the picker group")
				}
				group = group[:end]
				for _, want := range []string{
					`name="node" value="fixture-node" required dir="ltr" aria-describedby="connection-node-help"`,
					`<details hidden data-node-disclosure><summary aria-labelledby="pick-node-label picked-node" aria-describedby="connection-node-help"`,
					`<datalist id="connection-node-list"></datalist>`,
					`<small class="field-help" id="connection-node-help">` + panelText(lang, "ops_node_picker_help"),
				} {
					if !strings.Contains(group, want) {
						t.Errorf("missing SSR picker relationship %q", want)
					}
				}
				if strings.Count(body, `id="connection-node-help"`) != 1 {
					t.Error("node help ID must be unique")
				}
			})
		}
	}
}
