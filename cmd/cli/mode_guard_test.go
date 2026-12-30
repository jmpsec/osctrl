package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// dbManagerGlobals are the package-level managers only initialised with --db.
var dbManagerGlobals = []string{"adminUsers", "envs", "nodesmgr", "tagsmgr", "queriesmgr", "filecarves", "settingsmgr", "auditlogsmgr", "mfamgr", "db"}

// mentions reports whether n contains an identifier with one of the names.
func mentions(n ast.Node, names ...string) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		if id, ok := x.(*ast.Ident); ok {
			for _, name := range names {
				found = found || id.Name == name
			}
		}
		return !found
	})
	return found
}

// TestCommandsRegisteredForTheirMode keeps actions from being reachable in a
// mode whose globals (DB managers or osctrlAPI) are nil, which is a panic.
//
// Limits: it only matches identifier names inside the registered function's own
// body (a call to a helper in bothModeHelpers counts as both modes); other use
// through a helper function is not detected, and only registrations
// of a plain function identifier (cliWrapper*(name)) are inspected.
func TestCommandsRegisteredForTheirMode(t *testing.T) {
	fset := token.NewFileSet()
	files, _ := filepath.Glob("*.go")
	funcs := map[string]*ast.FuncDecl{}
	var mainFile *ast.File
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		if name == "main.go" {
			mainFile = f
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				funcs[fd.Name.Name] = fd
			}
		}
	}
	// Helpers that branch on the mode themselves: calling one counts as using
	// both modes. Each must really mention both.
	bothModeHelpers := []string{"editEnvConfigSection", "archiveNodesChunk"}
	for _, h := range bothModeHelpers {
		if funcs[h] == nil || !mentions(funcs[h].Body, "osctrlAPI") || !mentions(funcs[h].Body, "envs") {
			t.Errorf("%s is listed as handling both modes but does not use osctrlAPI and envs", h)
		}
	}
	// (i) and (ii): the plain cliWrapper means the action handles both modes.
	ast.Inspect(mainFile, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		wrapper, ok := call.Fun.(*ast.Ident)
		arg, isIdent := call.Args[0].(*ast.Ident)
		if !ok || !isIdent || funcs[arg.Name] == nil || !strings.HasPrefix(wrapper.Name, "cliWrapper") {
			return true
		}
		fd := funcs[arg.Name]
		usesAPI := mentions(fd.Body, append([]string{"osctrlAPI", "apiFlag"}, bothModeHelpers...)...)
		usesDB := mentions(fd.Body, append(append([]string{"dbFlag"}, dbManagerGlobals...), bothModeHelpers...)...)
		switch {
		case wrapper.Name == "cliWrapper" && !usesAPI:
			t.Errorf("%s only uses the database: register it with cliWrapperDB", arg.Name)
		case wrapper.Name == "cliWrapper" && !usesDB:
			t.Errorf("%s only uses the API: register it with cliWrapperAPI", arg.Name)
		case strings.HasPrefix(wrapper.Name, "cliWrapperDB") && mentions(fd.Body, "osctrlAPI"):
			t.Errorf("%s is registered DB-only but uses osctrlAPI", arg.Name)
		case wrapper.Name == "cliWrapperAPI" && usesDB:
			t.Errorf("%s is registered API-only but uses dbFlag or a DB manager", arg.Name)
		}
		return true
	})
	// (iii): a bare `if apiFlag {` runs with --db too (apiFlag defaults to
	// true) unless it is an else-if branch.
	for name, fd := range funcs {
		if name == "cliWrapperMode" || name == "checkAPI" { // checkAPI builds its own client
			continue
		}
		elseIfs := map[*ast.IfStmt]bool{}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if s, ok := n.(*ast.IfStmt); ok {
				if e, ok := s.Else.(*ast.IfStmt); ok {
					elseIfs[e] = true
				}
				if id, ok := s.Cond.(*ast.Ident); ok && id.Name == "apiFlag" && !elseIfs[s] {
					t.Errorf("%s: bare `if apiFlag {` at %s: use `else if apiFlag`", name, fset.Position(s.Pos()))
				}
			}
			return true
		})
	}
}

// TestOnlySettingsAddDeleteRemainDBOnly pins the commands without an API
// equivalent: settings, migrations and backups stay on the database and no
// command is API-only (cliWrapperAPI is kept for the guard and its tests).
func TestOnlySettingsAddDeleteRemainDBOnly(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		w, ok := call.Fun.(*ast.Ident)
		a, isIdent := call.Args[0].(*ast.Ident)
		if ok && isIdent && (w.Name == "cliWrapperDB" || w.Name == "cliWrapperDBConn" || w.Name == "cliWrapperAPI") {
			got[w.Name] = append(got[w.Name], a.Name)
		}
		return true
	})
	sort.Strings(got["cliWrapperDB"])
	if want := []string{"addSetting", "deleteSetting", "runMigrations"}; !reflect.DeepEqual(got["cliWrapperDB"], want) {
		t.Errorf("DB-only commands = %v, want %v", got["cliWrapperDB"], want)
	}
	// A backup holds every secret, so there is no API for it.
	if want := []string{"backupDatabase", "restoreDatabase"}; !reflect.DeepEqual(got["cliWrapperDBConn"], want) {
		t.Errorf("DB-only commands without managers = %v, want %v", got["cliWrapperDBConn"], want)
	}
	if len(got["cliWrapperAPI"]) != 0 {
		t.Errorf("no command should be API-only, got %v", got["cliWrapperAPI"])
	}
}

// main() prints returned errors as "❌ <err>", so an error text must not start
// with its own marker (it would print "❌ ❌ ...").
func TestErrorsHaveNoLeadingMarker(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "Errorf" && sel.Sel.Name != "New") {
				return true
			}
			if lit, ok := call.Args[0].(*ast.BasicLit); ok && strings.HasPrefix(lit.Value, `"❌`) {
				t.Errorf("%s: error text starts with ❌: %s", name, lit.Value)
			}
			return true
		})
	}
}
