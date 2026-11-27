package analyzer

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Finding represents a static AST or lint-ratchet violation (Volume 34).
type Finding struct {
	File    string
	Line    int
	Rule    string
	Message string
}

func (f Finding) String() string {
	return fmt.Sprintf("%s:%d [%s] %s", f.File, f.Line, f.Rule, f.Message)
}

var sqlCallNames = map[string]bool{
	"Query":    true,
	"QueryRow": true,
	"Exec":     true,
}

var httpOriginCallNames = map[string]bool{
	"Do":   true,
	"Get":  true,
	"Post": true,
}

// InspectSource parses a Go file and checks Volume 34 invariants:
// 1. NVA-V34-AST-01: Ban Go time.Now() expiry comparisons (.After/.Before) and SQL query clock args (CONTRA-001).
// 2. NVA-V34-AST-02: Ban bare //nolint suppressions without both reason and issue metadata.
// 3. NVA-V34-AST-03: Ban HTTP client calls (Do/Get/Post) inside a function that never closes a Body.
func InspectSource(filename string, src []byte) ([]Finding, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	var findings []Finding

	for _, cg := range file.Comments {
		for _, c := range cg.List {
			trimmed := strings.TrimSpace(c.Text)
			if strings.HasPrefix(trimmed, "//nolint") || strings.HasPrefix(trimmed, "// nolint") {
				if !strings.Contains(c.Text, "reason:") || !strings.Contains(c.Text, "issue:") {
					pos := fset.Position(c.Pos())
					findings = append(findings, Finding{
						File:    filename,
						Line:    pos.Line,
						Rule:    "NVA-V34-NOLINT",
						Message: "unjustified //nolint directive; require both reason: and issue: tracking",
					})
				}
			}
		}
	}

	isTest := strings.HasSuffix(filename, "_test.go")

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		var httpCallLine int
		hasBodyClose := false

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}

			if (sel.Sel.Name == "After" || sel.Sel.Name == "Before") && isTimeNowCall(sel.X) {
				pos := fset.Position(call.Pos())
				findings = append(findings, Finding{
					File:    filename,
					Line:    pos.Line,
					Rule:    "NVA-V34-CONTRA-001",
					Message: "banned time.Now()." + sel.Sel.Name + " expiry check; enforce PostgreSQL clock_timestamp() in SQL",
				})
			}

			if sqlCallNames[sel.Sel.Name] {
				for _, arg := range call.Args {
					if containsTimeNow(arg) {
						pos := fset.Position(arg.Pos())
						findings = append(findings, Finding{
							File:    filename,
							Line:    pos.Line,
							Rule:    "NVA-V34-CONTRA-001",
							Message: "banned Go time.Now() passed into SQL " + sel.Sel.Name + "; use PostgreSQL clock_timestamp()",
						})
					}
				}
			}

			if !isTest && httpOriginCallNames[sel.Sel.Name] && isLikelyHTTPClient(sel.X) && httpCallLine == 0 {
				httpCallLine = fset.Position(call.Pos()).Line
			}
			if sel.Sel.Name == "Close" && isBodySelector(sel.X) {
				hasBodyClose = true
			}
			return true
		})

		if !isTest && httpCallLine > 0 && !hasBodyClose {
			findings = append(findings, Finding{
				File:    filename,
				Line:    httpCallLine,
				Rule:    "NVA-V34-HTTP-BODY",
				Message: "HTTP request call in function " + fn.Name.Name + " without response Body.Close()",
			})
		}
	}
	return findings, nil
}

func isTimeNowCall(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == "time" && sel.Sel.Name == "Now"
}

func containsTimeNow(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok && isTimeNowCall(e) {
			found = true
			return false
		}
		return true
	})
	return found
}

func isLikelyHTTPClient(expr ast.Expr) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		lower := strings.ToLower(x.Name)
		return lower == "http" || strings.Contains(lower, "client") || lower == "hc"
	case *ast.SelectorExpr:
		return strings.Contains(strings.ToLower(x.Sel.Name), "client")
	}
	return false
}

func isBodySelector(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Body"
}

// ScanRepository walks all non-vendor Go files under root and returns findings.
func ScanRepository(root string) ([]Finding, error) {
	var all []Finding
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".cache", ".local", "dist":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		f, err := InspectSource(filepath.ToSlash(rel), src)
		if err != nil {
			return err
		}
		all = append(all, f...)
		return nil
	})
	return all, err
}
