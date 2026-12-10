// Command impact classifies only provably ordinary Go comment/formatting
// edits and string-value edits in NODRIX's localized message catalogs.
package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"io"
	"os"
	"reflect"
	"strings"
)

type sourcePair struct {
	Path, Before, After string
}

type lexeme struct {
	Kind token.Token
	Text string
}

func catalogPath(path string) bool {
	switch path {
	case "cmd/nodrix/panel_text.go", "cmd/nodrix/panel_capabilities_text.go",
		"cmd/nodrix/panel_connections_text.go", "cmd/nodrix/panel_evidence_text.go",
		"cmd/nodrix/panel_frp_text.go", "cmd/nodrix/panel_onboarding_text.go",
		"cmd/nodrix/panel_operations_text.go", "cmd/nodrix/panel_path_text.go",
		"cmd/nodrix/panel_probes_text.go":
		return true
	}
	return false
}

func ident(expr ast.Expr, name string) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == name
}

// Mask only literal display strings in the established map[string][2]string
// catalogs. Preserve every key, declaration, type and expression.
func catalogValues(file *ast.File) map[token.Pos]bool {
	values := make(map[token.Pos]bool)
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			v, ok := spec.(*ast.ValueSpec)
			if !ok || len(v.Names) != 1 || len(v.Values) != 1 ||
				!strings.HasPrefix(v.Names[0].Name, "panel") ||
				!strings.HasSuffix(v.Names[0].Name, "Messages") {
				continue
			}
			lit, ok := v.Values[0].(*ast.CompositeLit)
			if !ok {
				continue
			}
			mt, ok := lit.Type.(*ast.MapType)
			if !ok || !ident(mt.Key, "string") {
				continue
			}
			arr, ok := mt.Value.(*ast.ArrayType)
			if !ok || !ident(arr.Elt, "string") {
				continue
			}
			n, ok := arr.Len.(*ast.BasicLit)
			if !ok || n.Kind != token.INT || n.Value != "2" {
				continue
			}
			for _, elt := range lit.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := kv.Key.(*ast.BasicLit)
				if !ok || key.Kind != token.STRING {
					continue
				}
				pair, ok := kv.Value.(*ast.CompositeLit)
				if !ok || pair.Type != nil || len(pair.Elts) != 2 {
					continue
				}
				a, aok := pair.Elts[0].(*ast.BasicLit)
				b, bok := pair.Elts[1].(*ast.BasicLit)
				if aok && bok && a.Kind == token.STRING && b.Kind == token.STRING {
					values[a.Pos()] = true
					values[b.Pos()] = true
				}
			}
		}
	}
	return values
}

func ordinaryComment(c string) bool {
	// Compiler/build/line/cgo directives, example output, import comments
	// and tool-specific comments cannot be presumed to be ordinary prose.
	if !strings.HasPrefix(c, "// ") {
		return false
	}
	s := strings.TrimSpace(strings.TrimPrefix(c, "// "))
	lower := strings.ToLower(s)
	return !strings.Contains(s, ":") && !strings.HasPrefix(s, "+") &&
		!strings.HasPrefix(lower, "import ") && !strings.HasPrefix(lower, "export ") &&
		!strings.HasPrefix(lower, "nolint") && !strings.HasPrefix(lower, "line ")
}

func signature(path, src string, mask bool) ([]lexeme, bool) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return nil, false
	}
	for _, imp := range file.Imports {
		if imp.Path.Value == `"C"` {
			return nil, false
		}
	}
	// Conservatively leave any file containing a non-prose comment to
	// the ordinary checks. In particular, moving a directive can matter.
	for _, group := range file.Comments {
		for _, c := range group.List {
			if !ordinaryComment(c.Text) {
				return nil, false
			}
		}
	}
	var values map[token.Pos]bool
	if mask && catalogPath(path) {
		values = catalogValues(file)
	}
	var scan scanner.Scanner
	scan.Init(fset.File(file.Pos()), []byte(src), nil, scanner.ScanComments)
	var result []lexeme
	for {
		pos, kind, text := scan.Scan()
		if kind == token.EOF {
			break
		}
		if kind == token.COMMENT {
			continue
		}
		if values[pos] {
			text = "<catalog-value>"
		}
		result = append(result, lexeme{kind, text})
	}
	return result, scan.ErrorCount == 0
}

func classify(p sourcePair) string {
	a, ok := signature(p.Path, p.Before, false)
	b, bok := signature(p.Path, p.After, false)
	if !ok || !bok {
		return "functional"
	}
	if reflect.DeepEqual(a, b) {
		return "comment_or_format"
	}
	if catalogPath(p.Path) {
		a, ok = signature(p.Path, p.Before, true)
		b, bok = signature(p.Path, p.After, true)
		if ok && bok && reflect.DeepEqual(a, b) {
			return "catalog_text"
		}
	}
	return "functional"
}

func run(in io.Reader, out io.Writer) error {
	var pairs []sourcePair
	if err := json.NewDecoder(in).Decode(&pairs); err != nil {
		return err
	}
	result := make(map[string]string, len(pairs))
	for _, p := range pairs {
		result[p.Path] = classify(p)
	}
	return json.NewEncoder(out).Encode(result)
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(1)
	}
}
