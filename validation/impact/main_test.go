package main

import (
	"strings"
	"testing"
)

func TestClassification(t *testing.T) {
	catalog := `package main
var panelMessages = map[string][2]string{"name": {"Name", "Nom"}}
func title() string { return "Title" }
`
	code := "package p\n// ordinary comment\nfunc n() int { return 1 }\n"
	for _, tc := range []struct {
		name, path, before, after, want string
	}{
		{"comment", "internal/p/n.go", code, strings.Replace(code, "ordinary", "clearer", 1), "comment_or_format"},
		{"format", "internal/p/n.go", code, strings.Replace(code, "return 1", "return   1", 1), "comment_or_format"},
		{"literal", "internal/p/n.go", code, strings.Replace(code, "return 1", "return 2", 1), "functional"},
		{"build", "internal/p/n.go", "//go:build linux\n\n" + code, "//go:build windows\n\n" + code, "functional"},
		{"embed", "internal/p/n.go", "//go:embed one\n" + code, "//go:embed two\n" + code, "functional"},
		{"line", "internal/p/n.go", "//line a.go:10\n" + code, "//line b.go:20\n" + code, "functional"},
		{"example", "internal/p/n_test.go", code + "// Output: 1\n", code + "// Output: 2\n", "functional"},
		{"cgo", "internal/p/n.go", "package p\nimport \"C\"\n", "package p\n// comment\nimport \"C\"\n", "functional"},
		{"syntax", "internal/p/n.go", code, "package p\nfunc", "functional"},
		{"catalog value", "cmd/nodrix/panel_text.go", catalog, strings.Replace(catalog, "Name", "Display name", 1), "catalog_text"},
		{"catalog key", "cmd/nodrix/panel_text.go", catalog, strings.Replace(catalog, "\"name\"", "\"other\"", 1), "functional"},
		{"other code", "cmd/nodrix/panel_text.go", catalog, strings.Replace(catalog, "Title", "Other", 1), "functional"},
		{"unknown catalog", "internal/p/n.go", catalog, strings.Replace(catalog, "Name", "Other", 1), "functional"},
		{"new source", "internal/p/n.go", "", code, "functional"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classify(sourcePair{tc.path, tc.before, tc.after}); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}
