//go:build ignore

// Build this helper explicitly outside the application. Never load a target package.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type Source struct {
	Package string `json:"package"`
	File    string `json:"file"`
	Hash    string `json:"sha256"`
}

type Entry struct {
	Source
	Symbol       string `json:"symbol"`
	Line         int    `json:"line"`
	Registration int    `json:"registration_line"`
	Mux          string `json:"mux"`
}

func check(ok bool) {
	if !ok {
		fmt.Fprintln(os.Stderr, "Invalid HTTP discovery input")
		os.Exit(2)
	}
}

func read(path string, limit int64) ([]byte, string) {
	info, err := os.Lstat(path)
	check(err == nil && info.Mode().IsRegular() && info.Size() <= limit)
	f, err := os.Open(path)
	check(err == nil)
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	check(err == nil && int64(len(raw)) == info.Size())
	return raw, fmt.Sprintf("%x", sha256.Sum256(raw))
}

func httpName(file *ast.File) string {
	name := ""
	for _, imp := range file.Imports {
		if imp.Path.Value != `"net/http"` {
			continue
		}
		check(name == "")
		name = "http"
		if imp.Name != nil {
			name = imp.Name.Name
		}
		check(name != "_" && name != ".")
	}
	return name
}

func signature(fn *ast.FuncDecl, name string) bool {
	p := fn.Type.Params.List
	if fn.Recv != nil || fn.Type.Results != nil || fn.Type.TypeParams != nil || fn.Body == nil || len(p) != 2 || len(p[0].Names) > 1 || len(p[1].Names) > 1 {
		return false
	}
	matches := func(expr ast.Expr, member string) bool {
		sel, ok := expr.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != member {
			return false
		}
		id, ok := sel.X.(*ast.Ident)
		return ok && id.Name == name && id.Obj == nil
	}
	ptr, ok := p[1].Type.(*ast.StarExpr)
	return ok && matches(p[0].Type, "ResponseWriter") && matches(ptr.X, "Request")
}

// Accept one short declaration and only direct, straight-line registrations.
// Any other use (including escape or reassignment) loses receiver identity.
func customMux(file *ast.File, name string) map[*ast.Ident]bool {
	var mux *ast.Ident
	allowed := map[*ast.Ident]bool{}
	for _, d := range file.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		for _, stmt := range fn.Body.List {
			if a, ok := stmt.(*ast.AssignStmt); ok && a.Tok == token.DEFINE && len(a.Lhs) == 1 && len(a.Rhs) == 1 {
				id, named := a.Lhs[0].(*ast.Ident)
				call, created := a.Rhs[0].(*ast.CallExpr)
				if !named || id.Obj == nil || !created || len(call.Args) != 0 {
					continue
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "NewServeMux" {
					continue
				}
				pkg, ok := sel.X.(*ast.Ident)
				if !ok || pkg.Obj != nil || pkg.Name != name {
					continue
				}
				if mux != nil {
					return nil
				}
				mux = id
			}
			expr, ok := stmt.(*ast.ExprStmt)
			if !ok || mux == nil {
				continue
			}
			call, ok := expr.X.(*ast.CallExpr)
			if !ok {
				continue
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
				continue
			}
			id, ok := sel.X.(*ast.Ident)
			if ok && id.Obj == mux.Obj {
				allowed[id] = true
			}
		}
	}
	if mux != nil {
		ast.Inspect(file, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id != mux && id.Obj == mux.Obj && !allowed[id] {
				allowed = nil
			}
			return true
		})
	}
	return allowed
}

func inlineHandler(expr ast.Expr, pkg string) (*ast.Ident, bool) {
	wrap, ok := expr.(*ast.CallExpr)
	if !ok || wrap.Ellipsis.IsValid() || len(wrap.Args) != 1 {
		return nil, false
	}
	member, ok := wrap.Fun.(*ast.SelectorExpr)
	if !ok || member.Sel.Name != "HandlerFunc" {
		return nil, false
	}
	id, ok := member.X.(*ast.Ident)
	if !ok || id.Obj != nil || id.Name != pkg {
		return nil, false
	}
	handler, ok := wrap.Args[0].(*ast.Ident)
	return handler, ok
}

func main() {
	check(len(os.Args) == 4)
	calls, sum := read(os.Args[1], 16<<20)
	var capture struct {
		Entry string
		Files []Source
		Build struct {
			Version string `json:"go_version"`
		}
	}
	check(json.Unmarshal(calls, &capture) == nil && capture.Entry != "" && capture.Build.Version == runtime.Version())
	selected := os.Args[3]
	files := token.NewFileSet()
	var file *ast.File
	var source Source
	handlers := map[string]*ast.FuncDecl{}
	origins := map[*ast.FuncDecl]Source{}
	seen := map[string]bool{}
	for _, s := range capture.Files {
		if s.Package != capture.Entry {
			continue
		}
		check(len(seen) < 32 && !seen[strings.ToLower(s.File)] && filepath.IsLocal(s.File) && filepath.Base(s.File) == s.File && !strings.ContainsAny(s.File, "/\\:") && strings.HasSuffix(s.File, ".go") && !strings.HasSuffix(s.File, "_test.go"))
		seen[strings.ToLower(s.File)] = true
		raw, digest := read(filepath.Join(os.Args[2], s.File), 256<<10)
		check(digest == s.Hash)
		tree, err := parser.ParseFile(files, s.File, raw, 0)
		check(err == nil && tree.Name.Name == "main")
		if s.File == selected {
			file, source = tree, s
		}
		alias := httpName(tree)
		for _, d := range tree.Decls {
			if f, ok := d.(*ast.FuncDecl); ok && f.Recv == nil && f.Name.Name != "init" && f.Name.Name != "_" {
				check(handlers[f.Name.Name] == nil)
				handlers[f.Name.Name] = f
				if signature(f, alias) {
					origins[f] = s
				}
			}
		}
	}
	check(file != nil)
	name := httpName(file)
	custom := customMux(file, name)
	entries := []Entry{}
	gaps := []string{}
	line := func(n ast.Node) int { return files.PositionFor(n.Pos(), false).Line }
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
			return true
		}
		receiver, ok := sel.X.(*ast.Ident)
		mux := ""
		if ok && receiver.Name == name && receiver.Obj == nil {
			mux = "default"
		} else if custom[receiver] {
			mux = "custom"
		}
		if mux != "" && len(call.Args) == 2 && !call.Ellipsis.IsValid() {
			rule, literal := call.Args[0].(*ast.BasicLit)
			id, direct := call.Args[1].(*ast.Ident)
			if sel.Sel.Name == "Handle" {
				id, direct = inlineHandler(call.Args[1], name)
			}
			if literal && rule.Kind == token.STRING && direct {
				fn := handlers[id.Name]
				origin, valid := origins[fn]
				if valid && ((origin == source && id.Obj == fn.Name.Obj) || (origin != source && id.Obj == nil)) && len(entries) < 64 {
					entries = append(entries, Entry{origin, id.Name, line(fn), line(call), mux})
					return true
				}
			}
		}
		if len(gaps) == 0 {
			gaps = append(gaps, "unresolved_registration")
		}
		return true
	})
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{"schema_version": 1, "calls_sha256": sum, "source": source, "entries": entries, "reasons": gaps, "registration_proven": false}) == nil)
}
