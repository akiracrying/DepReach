//go:build ignore

// Build this file alone with a trusted Go 1.24+ toolchain. The producer
// consumes a successful go list capture and a read-only source snapshot.
// Neither the producer nor its type importer invokes any project tools.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

type environment struct {
	Version string   `json:"go_version"`
	OS      string   `json:"goos"`
	Arch    string   `json:"goarch"`
	Tags    []string `json:"tags"`
	Cgo     bool     `json:"cgo"`
}

type file struct {
	Package string `json:"package"`
	File    string `json:"file"`
	Hash    string `json:"sha256"`
}

type edge struct {
	Package string `json:"package"`
	Symbol  string `json:"symbol"`
	Line    int    `json:"line"`
}

type function struct {
	Package string   `json:"package"`
	Symbol  string   `json:"symbol"`
	File    string   `json:"file"`
	Line    int      `json:"line"`
	Calls   []edge   `json:"calls"`
	Gaps    []string `json:"gaps"`
}

type capture struct {
	Format    string      `json:"format"`
	Schema    int         `json:"schema_version"`
	Input     string      `json:"input_sha256"`
	Build     environment `json:"build"`
	Entry     string      `json:"entry"`
	Files     []file      `json:"files"`
	Functions []function  `json:"functions"`
}

// Dir and GoMod in a listing are deliberately never decoded.
type record struct {
	ImportPath, Name, ForTest                  string
	Standard, DepOnly, Incomplete              bool
	Error                                      any
	DepsErrors                                 []any
	GoFiles, InvalidGoFiles, CgoFiles, Imports []string
	ImportMap                                  map[string]string
	Module                                     *struct {
		Path, Version  string
		Main           bool
		Replace, Error any
	}
}

type analysis struct {
	capture
	app, modules                    *os.Root
	context                         build.Context
	fset                            *token.FileSet
	records                         map[string]*record
	packages                        map[string]*types.Package
	symbols                         map[*types.Func]string
	visiting                        map[string]bool
	sourceBytes, sourceCount, edges int
}

var (
	segment  = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_~.+-]{0,213}$`)
	version  = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?(?:\+incompatible)?$`)
	filename = regexp.MustCompile(`^[\pL\p{Nd}][\pL\p{Nd}._+-]*\.go$`)
	tagName  = regexp.MustCompile(`^[A-Za-z0-9_.]{1,128}$`)
	platform = regexp.MustCompile(`^[a-z0-9]{1,32}$`)
)

type invalid string

func require(ok bool, message invalid) {
	if !ok {
		panic(message)
	}
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func root(path string) *os.Root {
	abs, err := filepath.Abs(path)
	require(path != "" && err == nil && !strings.HasPrefix(filepath.ToSlash(abs), "//"), "invalid root")
	for dir := abs; ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		require(err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0, "invalid directory")
		if dir == filepath.Dir(dir) {
			break
		}
	}
	r, err := os.OpenRoot(abs)
	require(err == nil, "cannot open directory")
	return r
}

func read(r *os.Root, name string, limit int) []byte {
	before, err := r.Lstat(name)
	require(err == nil && before.Mode().IsRegular() && before.Size() > 0 && before.Size() <= int64(limit), "invalid or oversized input file")
	// On Unix the stat record exposes hard links. The portable Windows
	// FileInfo record lacks a link count, so use a trusted standalone copy.
	if runtime.GOOS != "windows" {
		links := reflect.Indirect(reflect.ValueOf(before.Sys())).FieldByName("Nlink")
		require(links.IsValid() && ((links.CanUint() && links.Uint() == 1) || (links.CanInt() && links.Int() == 1)), "linked input file")
	}
	f, err := r.Open(name)
	require(err == nil, "cannot open file")
	defer f.Close()
	current, err := f.Stat()
	require(err == nil && os.SameFile(before, current), "file changed")
	raw, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	require(err == nil && int64(len(raw)) == before.Size(), "file changed")
	after, err := r.Lstat(name)
	require(err == nil && os.SameFile(before, after) && before.ModTime() == after.ModTime() && after.Size() == before.Size(), "file changed")
	return raw
}

func validatePath(path string) {
	parts := strings.Split(path, "/")
	require(len(path) <= 1024 && len(parts) <= 64 && filepath.IsLocal(path), "invalid package path")
	for _, s := range parts {
		require(segment.MatchString(s) && !strings.HasSuffix(s, "."), "invalid package path")
	}
}

// The Go module cache encodes uppercase ASCII letters with ! followed by
// the lowercase letter. Subdirectories inside a module keep original case.
func escaped(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c >= 'A' && c <= 'Z' {
			b.WriteByte('!')
			c += 'a' - 'A'
		}
		b.WriteRune(c)
	}
	return b.String()
}

func (a *analysis) directory(p *record) *os.Root {
	m := p.Module
	validatePath(m.Path)
	require(m.Replace == nil && m.Error == nil && !strings.Contains(m.Path, "+") &&
		(p.ImportPath == m.Path || strings.HasPrefix(p.ImportPath, m.Path+"/")), "unsupported module identity")
	base := a.app
	rel := strings.TrimPrefix(strings.TrimPrefix(p.ImportPath, m.Path), "/")
	if m.Main {
		require(m.Version == "" && a.records[a.Entry].Module.Path == m.Path, "inconsistent main module")
	} else {
		require(len(m.Version) <= 256 && version.MatchString(m.Version), "invalid module version")
		base = a.modules
		rel = escaped(m.Path+"@"+m.Version) + "/" + rel
	}
	dir := "."
	for _, part := range strings.Split(rel, "/") {
		if part == "" {
			continue
		}
		dir = filepath.Join(dir, part)
		info, err := base.Lstat(dir)
		require(err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0, "invalid source directory")
	}
	r, err := base.OpenRoot(dir)
	require(err == nil, "cannot open source directory")
	return r
}

func (a *analysis) parse(p *record) []*ast.File {
	dir := a.directory(p)
	defer dir.Close()
	require(len(p.GoFiles) > 0 && len(p.CgoFiles) == 0 && len(p.InvalidGoFiles) == 0 && len(p.ImportMap) == 0, "unsupported Go file selection")
	selected := map[string]bool{}
	for _, name := range p.GoFiles {
		require(!selected[name] && len(name) <= 255 && filename.MatchString(name) && !strings.HasSuffix(name, "_test.go"), "invalid selected filename")
		selected[name] = true
	}
	// Check the whole directory so that a missing newly selected file fails
	// even when all of the previously selected files still match.
	handle, err := dir.Open(".")
	require(err == nil, "cannot inspect package directory")
	defer handle.Close()
	entries, err := handle.ReadDir(16385)
	require((err == nil || err == io.EOF) && len(entries) <= 16384, "invalid package directory")
	var names []string
	for _, item := range entries {
		name := item.Name()
		if item.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	var files []*ast.File
	imports := map[string]bool{}
	for _, name := range names {
		a.sourceCount++
		require(a.sourceCount <= 4096, "source file limit")
		data := read(dir, name, min(2<<20, (16<<20)-a.sourceBytes))
		a.sourceBytes += len(data)
		ctx := a.context
		ctx.OpenFile = func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
		match, err := ctx.MatchFile(".", name)
		require(err == nil, "invalid build constraints")
		if !match {
			continue
		}
		f, err := parser.ParseFile(a.fset, name, data, parser.SkipObjectResolution)
		require(err == nil && f.Name.Name == p.Name, "invalid selected Go source")
		cgo := false
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			require(err == nil, "invalid import")
			if path == "C" {
				cgo = true
			}
		}
		if cgo {
			continue
		}
		require(selected[name], "build selection differs from listing")
		delete(selected, name)
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			imports[path] = true
		}
		a.Files = append(a.Files, file{p.ImportPath, name, digest(data)})
		files = append(files, f)
	}
	require(len(selected) == 0 && len(imports) == len(p.Imports), "build selection differs from listing")
	for _, name := range p.Imports {
		require(imports[name] && a.records[name] != nil, "unresolved package import")
		delete(imports, name)
	}
	require(len(imports) == 0, "inconsistent package imports")
	return files
}

// encoding/json accepts case-insensitive struct keys and merges duplicate
// objects. Reject those ambiguities before binding either package or module
// fields. The scanner separately validates the complete listing.
func checkKeys(raw []byte, fields reflect.Type) {
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	require(err == nil && start == json.Delim('{'), "invalid listing object")
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		key, ok := t.(string)
		require(err == nil && ok && !seen[key], "duplicate listing field")
		seen[key] = true
		var value json.RawMessage
		require(d.Decode(&value) == nil, "invalid listing field")
		for i := 0; i < fields.NumField(); i++ {
			field := fields.Field(i)
			if strings.EqualFold(field.Name, key) {
				require(field.Name == key, "ambiguous listing field")
				if key == "Module" && !bytes.Equal(value, []byte("null")) {
					checkKeys(value, field.Type.Elem())
				}
				break
			}
		}
	}
}

func (a *analysis) load(data []byte) {
	require(utf8.Valid(data), "invalid listing encoding")
	dec := json.NewDecoder(bytes.NewReader(data))
	array := bytes.HasPrefix(bytes.TrimSpace(data), []byte("["))
	if array {
		_, err := dec.Token()
		require(err == nil, "invalid listing")
	}
	n := 0
	for dec.More() {
		var raw json.RawMessage
		require(len(a.records) < 20000 && dec.Decode(&raw) == nil, "invalid listing")
		checkKeys(raw, reflect.TypeOf(record{}))
		p := new(record)
		require(json.Unmarshal(raw, p) == nil && !p.Incomplete && p.Error == nil && len(p.DepsErrors) == 0 && p.ForTest == "", "invalid package record")
		validatePath(p.ImportPath)
		require(a.records[p.ImportPath] == nil && token.IsIdentifier(p.Name), "invalid package identity")
		a.records[p.ImportPath] = p
		if p.Standard {
			require(p.Module == nil && !strings.Contains(strings.Split(p.ImportPath, "/")[0], "."), "invalid standard package")
			pkg := types.NewPackage(p.ImportPath, p.Name)
			pkg.MarkComplete()
			if p.ImportPath == "unsafe" {
				pkg = types.Unsafe
			}
			a.packages[p.ImportPath] = pkg
			continue
		}
		n++
		require(n <= 1024 && p.Module != nil, "unsupported module listing")
		if !p.DepOnly {
			require(p.Name == "main" && p.Module.Main && a.Entry == "", "expected one main package")
			a.Entry = p.ImportPath
		} else {
			require(p.Name != "main", "unexpected additional main package")
		}
	}
	if array {
		t, err := dec.Token()
		require(err == nil && t == json.Delim(']'), "invalid listing")
	}
	require(dec.Decode(new(any)) == io.EOF && a.Entry != "", "expected a complete main package listing")
}

// No fallback importer. Standard packages are opaque, except for compiler
// builtins in unsafe. This never shells out to go list or loads archives.
func (a *analysis) Import(path string) (*types.Package, error) {
	pkg := a.packages[path]
	if pkg == nil {
		return nil, fmt.Errorf("package outside the captured graph")
	}
	return pkg, nil
}

func (a *analysis) check(path string) {
	if a.packages[path] != nil {
		return
	}
	require(!a.visiting[path], "import cycle")
	a.visiting[path] = true
	p := a.records[path]
	files := a.parse(p)
	for _, dep := range p.Imports {
		a.check(dep)
	}
	info := &types.Info{
		Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{}, Types: map[ast.Expr]types.TypeAndValue{},
	}
	var invalid []token.Pos
	config := types.Config{Importer: a, Sizes: types.SizesFor("gc", a.Build.Arch), Error: func(err error) {
		require(len(invalid) < 10000, "type error limit")
		invalid = append(invalid, err.(types.Error).Pos)
	}}
	pkg, err := config.Check(path, a.fset, files, info)
	slices.Sort(invalid)
	require(pkg != nil, "cannot check package")
	a.packages[path] = pkg
	var declarations []*ast.FuncDecl
	for _, f := range files {
		for _, d := range f.Decls {
			decl, ok := d.(*ast.FuncDecl)
			if !ok || decl.Name.Name == "_" || (decl.Recv == nil && decl.Name.Name == "init") {
				continue
			}
			fn, ok := info.Defs[decl.Name].(*types.Func)
			require(ok, "ambiguous function declaration")
			sig := fn.Type().(*types.Signature)
			if sig.TypeParams().Len() != 0 || sig.RecvTypeParams().Len() != 0 {
				continue
			}
			name := fn.Name()
			if recv := sig.Recv(); recv != nil {
				t := types.Unalias(recv.Type())
				if ptr, ok := t.(*types.Pointer); ok {
					t = types.Unalias(ptr.Elem())
				}
				named, ok := t.(*types.Named)
				require(ok, "unsupported method receiver")
				name = named.Obj().Name() + "." + name
			}
			require(utf8.RuneCountInString(name) <= 256 && len(a.symbols) < 20000, "function limit")
			a.symbols[fn] = name
			declarations = append(declarations, decl)
		}
	}
	for _, decl := range declarations {
		fn := info.Defs[decl.Name].(*types.Func)
		pos := a.fset.PositionFor(decl.Pos(), false)
		calls, gaps := a.inspect(decl.Body, info, path, invalid)
		if err != nil {
			gaps["type_error"] = true
		}
		if path == a.Entry && a.symbols[fn] == "main" {
			sig := fn.Type().(*types.Signature)
			require(sig.Params().Len() == 0 && sig.Results().Len() == 0 && decl.Body != nil, "invalid main entry")
		}
		reasons := slices.AppendSeq([]string{}, maps.Keys(gaps))
		slices.Sort(reasons)
		a.Functions = append(a.Functions, function{path, a.symbols[fn], pos.Filename, pos.Line, calls, reasons})
	}
}

func (a *analysis) resolve(call *ast.CallExpr, info *types.Info, path string) (edge, string) {
	if info.Types[call.Fun].IsType() {
		return edge{}, ""
	}
	var obj types.Object
	switch expr := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		obj = info.Uses[expr]
	case *ast.SelectorExpr:
		if sel := info.Selections[expr]; sel != nil {
			if sel.Kind() != types.FieldVal && types.IsInterface(sel.Recv()) {
				return edge{}, "interface_dispatch"
			}
			obj = sel.Obj()
		} else {
			if id, ok := ast.Unparen(expr.X).(*ast.Ident); ok {
				if pkg, ok := info.Uses[id].(*types.PkgName); ok {
					imp := pkg.Imported().Path()
					if imp == "reflect" {
						return edge{}, "reflection"
					}
					if rec := a.records[imp]; rec != nil && rec.Standard {
						return edge{}, "standard_library"
					}
				}
			}
			obj = info.Uses[expr.Sel]
		}
	case *ast.FuncLit:
		return edge{}, "closure"
	default:
		return edge{}, "unsupported_call"
	}
	switch fn := obj.(type) {
	case *types.Builtin:
		return edge{}, ""
	case *types.Var:
		return edge{}, "indirect_call"
	case *types.Func:
		if recv := fn.Type().(*types.Signature).Recv(); recv != nil && types.IsInterface(recv.Type()) {
			return edge{}, "interface_dispatch"
		}
		symbol, ok := a.symbols[fn]
		if !ok || fn.Pkg() == nil {
			return edge{}, "unsupported_call"
		}
		target := fn.Pkg().Path()
		if target != path && (!fn.Exported() || !slices.Contains(a.records[path].Imports, target)) {
			return edge{}, "unsupported_call"
		}
		return edge{target, symbol, a.fset.PositionFor(call.Pos(), false).Line}, ""
	}
	return edge{}, "unsupported_call"
}

// A constant switch can discard nonmatching cases. A dynamic case
// expression prevents this shortcut because it may itself call a function.
func selectedCase(n *ast.SwitchStmt, info *types.Info) (int, bool) {
	tag := constant.MakeBool(true)
	if n.Tag != nil {
		tag = info.Types[n.Tag].Value
	}
	if tag == nil || tag.Kind() == constant.Unknown {
		return -1, false
	}
	fallback := -1
	for i, stmt := range n.Body.List {
		clause := stmt.(*ast.CaseClause)
		if len(clause.List) == 0 {
			fallback = i
		}
		for _, expr := range clause.List {
			v := info.Types[expr].Value
			if v == nil || v.Kind() != tag.Kind() {
				return -1, false
			}
			if constant.Compare(tag, token.EQL, v) {
				return i, true
			}
		}
	}
	return fallback, true
}

func (a *analysis) inspect(body *ast.BlockStmt, info *types.Info, path string, invalid []token.Pos) ([]edge, map[string]bool) {
	calls := []edge{}
	gaps := map[string]bool{}
	if body == nil {
		gaps["missing_body"] = true
		return calls, gaps
	}
	seen := map[edge]bool{}
	stops := map[ast.Stmt]bool{}
	// Never attribute a closure's body to its enclosing function. Skip
	// compile-time constants and dead branches selected by constant guards.
	var visit func(ast.Node) bool
	walk := func(n ast.Node) {
		if n != nil {
			ast.Inspect(n, visit)
		}
	}
	condition := func(expr ast.Expr) (bool, bool) {
		value := info.Types[expr].Value
		if value != nil && value.Kind() == constant.Bool {
			return constant.BoolVal(value), true
		}
		return false, false
	}
	visit = func(node ast.Node) bool {
		if expr, ok := node.(ast.Expr); ok && info.Types[expr].Value != nil {
			return false
		}
		switch n := node.(type) {
		case *ast.BlockStmt:
			for i, stmt := range n.List {
				walk(stmt)
				if stops[stmt] {
					stops[n] = true
					// A later label could still be reached by goto. Preserve
					// the gap instead of attributing the tail to this path.
					for _, tail := range n.List[i+1:] {
						if _, ok := tail.(*ast.LabeledStmt); ok {
							gaps["unsupported_call"] = true
						}
					}
					return false
				}
			}
			return false
		case *ast.ReturnStmt:
			stops[n] = true
		case *ast.BranchStmt:
			stops[n] = true
			if n.Tok == token.GOTO {
				gaps["unsupported_call"] = true
			}
		case *ast.ExprStmt:
			if call, ok := ast.Unparen(n.X).(*ast.CallExpr); ok {
				if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && info.Uses[id] == types.Universe.Lookup("panic") {
					stops[n] = true
				}
			}
		case *ast.SwitchStmt:
			if i, known := selectedCase(n, info); known {
				walk(n.Init)
				for ; i >= 0 && i < len(n.Body.List); i++ {
					clause := n.Body.List[i].(*ast.CaseClause)
					walk(clause)
					if len(clause.Body) == 0 {
						break
					}
					branch, ok := clause.Body[len(clause.Body)-1].(*ast.BranchStmt)
					if !ok || branch.Tok != token.FALLTHROUGH {
						break
					}
				}
				return false
			}
		case *ast.CaseClause:
			for _, cond := range n.List {
				walk(cond)
			}
			walk(&ast.BlockStmt{List: n.Body})
			return false
		case *ast.CommClause:
			walk(n.Comm)
			walk(&ast.BlockStmt{List: n.Body})
			return false
		case *ast.FuncLit:
			gaps["closure"] = true
			return false
		case *ast.BinaryExpr:
			if v, ok := condition(n.X); ok && (n.Op == token.LAND && !v || n.Op == token.LOR && v) {
				return false
			}
		case *ast.IfStmt:
			walk(n.Init)
			if v, ok := condition(n.Cond); ok {
				var selected ast.Stmt = n.Body
				if !v {
					selected = n.Else
				}
				walk(selected)
				stops[n] = stops[selected]
			} else {
				walk(n.Cond)
				walk(n.Body)
				walk(n.Else)
				stops[n] = stops[n.Body] && stops[n.Else]
			}
			return false
		case *ast.ForStmt:
			if v, ok := condition(n.Cond); ok && !v {
				walk(n.Init)
				return false
			}
		case *ast.RangeStmt:
			// Ranging over a function invokes an iterator implicitly.
			if t := info.TypeOf(n.X); t != nil {
				if _, ok := t.Underlying().(*types.Signature); ok {
					gaps["indirect_call"] = true
				}
			}
		case *ast.CallExpr:
			call, gap := a.resolve(n, info, path)
			if gap != "" {
				gaps[gap] = true
			}
			// A partial type check can resolve the callee even on a call
			// with invalid arguments. Such an expression is not an edge.
			i, _ := slices.BinarySearch(invalid, n.Pos())
			if i < len(invalid) && invalid[i] <= n.End() {
				return true
			}
			if call.Symbol != "" && !seen[call] {
				a.edges++
				require(a.edges <= 100000, "call limit")
				seen[call] = true
				calls = append(calls, call)
			}
		}
		return true
	}
	walk(body)
	return calls, gaps
}

func run() {
	deps := flag.String("deps", "", "Successful go list -deps -json export")
	app := flag.String("app", "", "Main module root")
	modules := flag.String("modules", "", "Read-only module cache")
	targetOS := flag.String("goos", "", "Selected GOOS")
	arch := flag.String("goarch", "", "Selected GOARCH")
	tags := flag.String("tags", "", "Comma-separated build tags")
	flag.Parse()
	require(flag.NArg() == 0 && *deps != "" && *app != "" && *modules != "" && platform.MatchString(*targetOS) &&
		types.SizesFor("gc", *arch) != nil, "expected -deps, -app, -modules, -goos and -goarch")
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = *targetOS, *arch, false
	ctx.BuildTags = []string{}
	if *tags != "" {
		ctx.BuildTags = strings.Split(*tags, ",")
		require(len(ctx.BuildTags) <= 64, "too many build tags")
		for _, tag := range ctx.BuildTags {
			require(tagName.MatchString(tag) && tag != "cgo", "invalid build tag")
		}
		slices.Sort(ctx.BuildTags)
		ctx.BuildTags = slices.Compact(ctx.BuildTags)
	}
	// Go's default tool tags describe the producer host. Avoid reusing
	// architecture-specific feature tags from another architecture.
	if *arch != runtime.GOARCH {
		ctx.ToolTags = slices.DeleteFunc(slices.Clone(ctx.ToolTags), func(t string) bool { return !strings.HasPrefix(t, "goexperiment.") })
		if *arch == "amd64" {
			ctx.ToolTags = append(ctx.ToolTags, "amd64.v1")
		}
	}
	folder := root(filepath.Dir(*deps))
	defer folder.Close()
	raw := read(folder, filepath.Base(*deps), 16<<20)
	a := analysis{
		capture: capture{
			Format: "depreach.go.calls", Schema: 1, Input: digest(raw),
			Build: environment{runtime.Version(), *targetOS, *arch, ctx.BuildTags, false},
		},
		context: ctx, fset: token.NewFileSet(), records: map[string]*record{},
		packages: map[string]*types.Package{}, symbols: map[*types.Func]string{}, visiting: map[string]bool{},
	}
	a.load(raw)
	a.app = root(*app)
	defer a.app.Close()
	a.modules = root(*modules)
	defer a.modules.Close()
	a.check(a.Entry)
	require(len(a.packages) == len(a.records), "unconnected packages")
	require(slices.ContainsFunc(a.Functions, func(fn function) bool { return fn.Package == a.Entry && fn.Symbol == "main" }), "missing main entry")
	data, err := json.Marshal(a.capture)
	require(err == nil && len(data) < 16<<20, "capture exceeds output limit")
	if _, err := os.Stdout.Write(append(data, '\n')); err != nil {
		os.Exit(1)
	}
}

func main() {
	defer func() {
		if problem := recover(); problem != nil {
			// Diagnostics and type errors may include source text or local paths.
			reason, ok := problem.(invalid)
			if !ok {
				reason = "unsupported source"
			}
			fmt.Fprintln(os.Stderr, "Cannot capture Go calls:", reason)
			os.Exit(1)
		}
	}()
	run()
}
