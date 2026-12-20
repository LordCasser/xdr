package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"maps"
	"strconv"
	"strings"
)

// SinksImportPath is the Go import path injected into woven files for runtime sink guards.
const (
	SinksImportPath  = "xdr/planes/app/rasp-go/sinks"
	SinksImportAlias = "_xdr_sinks"
)

// WeaveStats reports how many sink sites were proven statically constant (0ns skip)
// versus rewritten with dynamic RASP guards.
type WeaveStats struct {
	TotalSinks       int
	SkippedConstants int
	WovenDynamic     int
	WovenSQL         int
	WovenFile        int
	WovenExec        int
}

// IsStaticConstantExpr reports whether expr is a compile-time constant expression
// (string/numeric/char basic literal, declared const identifier, parenthesized constant,
// or `+` concatenation of constants) requiring zero runtime RASP inspection.
func IsStaticConstantExpr(expr ast.Expr, consts map[string]bool) bool {
	if expr == nil {
		return false
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return IsStaticConstantExpr(e.X, consts)
	case *ast.BasicLit:
		return e.Kind == token.STRING || e.Kind == token.INT || e.Kind == token.FLOAT || e.Kind == token.CHAR
	case *ast.Ident:
		return consts != nil && consts[e.Name]
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return false
		}
		return IsStaticConstantExpr(e.X, consts) && IsStaticConstantExpr(e.Y, consts)
	default:
		return false
	}
}

// CollectFileConsts extracts all package-level const identifier names declared in file.
func CollectFileConsts(file *ast.File) map[string]bool {
	consts := make(map[string]bool)
	if file == nil {
		return consts
	}
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		collectConstGenDecl(gd, consts)
	}
	return consts
}

func collectConstGenDecl(gd *ast.GenDecl, consts map[string]bool) {
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for _, ident := range vs.Names {
			if ident.Name != "_" {
				consts[ident.Name] = true
			}
		}
	}
}

type funcScope struct {
	consts       map[string]bool
	ctxIdent     string
	returnsError bool
	returnTypes  []ast.Expr // all return types when returnsError == true
	tempSeq      int
	gotoTargets  map[string]bool
}

func cloneScope(parent *funcScope) *funcScope {
	return &funcScope{
		consts:       maps.Clone(parent.consts),
		ctxIdent:     parent.ctxIdent,
		returnsError: parent.returnsError,
		returnTypes:  parent.returnTypes,
		tempSeq:      parent.tempSeq,
		gotoTargets:  parent.gotoTargets,
	}
}

func (fs *funcScope) hasGoto() bool {
	return len(fs.gotoTargets) > 0
}

func collectGotoTargets(body *ast.BlockStmt) map[string]bool {
	if body == nil {
		return nil
	}
	var targets map[string]bool
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if _, isLit := n.(*ast.FuncLit); isLit {
			// goto cannot cross function-literal boundaries.
			return false
		}
		bs, ok := n.(*ast.BranchStmt)
		if ok && bs.Tok == token.GOTO {
			if targets == nil {
				targets = make(map[string]bool)
			}
			if bs.Label != nil {
				targets[bs.Label.Name] = true
			} else {
				targets[""] = true
			}
		}
		return true
	})
	return targets
}

func (fs *funcScope) nextTemp(prefix string) string {
	fs.tempSeq++
	return fmt.Sprintf("_xdr%s%d", prefix, fs.tempSeq)
}

func removeShadowedExpr(expr ast.Expr, scope *funcScope) {
	if ident, ok := expr.(*ast.Ident); ok && ident.Name != "_" {
		delete(scope.consts, ident.Name)
	}
}

type fileWeaver struct {
	fset           *token.FileSet
	file           *ast.File
	pkgConsts      map[string]bool
	osAlias        string
	execAlias      string
	ctxAlias       string
	sinksAlias     string
	hasSinksImp    bool
	blankSinksSpec *ast.ImportSpec
	stats          WeaveStats
}

// WeaveFile parses Go source src, skips compile-time constant SQL/file/exec calls
// with zero overhead, and inserts RASP guard checks ahead of dynamic sink calls.
// If no dynamic sinks require weaving, the original bytes are returned unmodified.
func WeaveFile(src []byte) ([]byte, WeaveStats, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", src, parser.ParseComments)
	if err != nil {
		return nil, WeaveStats{}, fmt.Errorf("parse go source: %w", err)
	}

	w := &fileWeaver{
		fset:       fset,
		file:       file,
		pkgConsts:  CollectFileConsts(file),
		sinksAlias: SinksImportAlias,
	}
	w.inspectImports()

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		fs := w.buildFuncScope(fn.Type, fn.Recv, fn.Body, w.pkgConsts)
		w.weaveBlock(fn.Body, fs)
	}

	if w.stats.WovenDynamic == 0 {
		return src, w.stats, nil
	}

	if !w.hasSinksImp {
		if w.blankSinksSpec != nil {
			w.blankSinksSpec.Name = ast.NewIdent(w.sinksAlias)
		} else {
			w.addSinksImport()
		}
	}

	var out bytes.Buffer
	if err := format.Node(&out, fset, file); err != nil {
		return nil, w.stats, fmt.Errorf("format woven go source: %w", err)
	}
	return out.Bytes(), w.stats, nil
}

func (w *fileWeaver) inspectImports() {
	for _, imp := range w.file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		alias := defaultImportAlias(path, imp.Name)
		switch path {
		case "os":
			w.osAlias = alias
		case "os/exec":
			w.execAlias = alias
		case "context":
			w.ctxAlias = alias
		case SinksImportPath:
			if alias == "_" {
				w.blankSinksSpec = imp
			} else if alias != "" && alias != "." {
				w.hasSinksImp = true
				w.sinksAlias = alias
			}
		}
	}
}

func defaultImportAlias(importPath string, name *ast.Ident) string {
	if name != nil {
		return name.Name
	}
	idx := strings.LastIndexByte(importPath, '/')
	if idx >= 0 {
		return importPath[idx+1:]
	}
	return importPath
}

func (w *fileWeaver) addSinksImport() {
	spec := &ast.ImportSpec{
		Name: ast.NewIdent(w.sinksAlias),
		Path: &ast.BasicLit{
			Kind:  token.STRING,
			Value: strconv.Quote(SinksImportPath),
		},
	}

	// If there is already a parenthesized import block, append into it cleanly.
	for _, decl := range w.file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if ok && gd.Tok == token.IMPORT && gd.Lparen.IsValid() {
			gd.Specs = append(gd.Specs, spec)
			w.file.Imports = append(w.file.Imports, spec)
			return
		}
	}

	// Otherwise insert a standalone import declaration at the top of Decls so synthetic
	// Lparen/Rparen positions never collide with existing comments or FileSet offsets.
	impDecl := &ast.GenDecl{
		Tok:   token.IMPORT,
		Specs: []ast.Spec{spec},
	}
	w.file.Decls = append([]ast.Decl{impDecl}, w.file.Decls...)
	w.file.Imports = append(w.file.Imports, spec)
}

func (w *fileWeaver) buildFuncScope(ft *ast.FuncType, recv *ast.FieldList, body *ast.BlockStmt, baseConsts map[string]bool) *funcScope {
	consts := maps.Clone(baseConsts)
	if consts == nil {
		consts = make(map[string]bool)
	}
	fs := &funcScope{
		consts:      consts,
		gotoTargets: collectGotoTargets(body),
	}

	if recv != nil {
		for _, field := range recv.List {
			for _, name := range field.Names {
				delete(fs.consts, name.Name)
			}
		}
	}

	if ft != nil && ft.Params != nil {
		for _, field := range ft.Params.List {
			isCtx := w.isContextType(field.Type)
			for _, name := range field.Names {
				delete(fs.consts, name.Name)
				if isCtx && fs.ctxIdent == "" && name.Name != "_" {
					fs.ctxIdent = name.Name
				}
			}
		}
	}

	if ft != nil && ft.Results != nil {
		var retTypes []ast.Expr
		for _, field := range ft.Results.List {
			count := max(len(field.Names), 1)
			for range count {
				retTypes = append(retTypes, field.Type)
			}
			for _, name := range field.Names {
				delete(fs.consts, name.Name)
			}
		}
		if len(retTypes) > 0 && isErrorType(retTypes[len(retTypes)-1]) {
			fs.returnsError = true
			fs.returnTypes = retTypes
		}
	}

	return fs
}

func (w *fileWeaver) isContextType(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Context" {
		return false
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	expected := w.ctxAlias
	if expected == "" {
		expected = "context"
	}
	return pkgIdent.Name == expected
}

func isErrorType(expr ast.Expr) bool {
	ident, ok := expr.(*ast.Ident)
	return ok && ident.Name == "error"
}

func (w *fileWeaver) weaveBlock(block *ast.BlockStmt, parentScope *funcScope) {
	if block == nil {
		return
	}

	// Copy const map so inner-block const/var shadowing does not leak to sibling blocks.
	scope := cloneScope(parentScope)

	var out []ast.Stmt
	for _, stmt := range block.List {
		out = append(out, w.weaveSingleStmt(stmt, scope)...)
	}
	block.List = out
	parentScope.tempSeq = scope.tempSeq
}

func stmtsContainDecl(stmts []ast.Stmt) bool {
	for _, st := range stmts {
		switch s := st.(type) {
		case *ast.AssignStmt:
			if s.Tok == token.DEFINE {
				return true
			}
		case *ast.DeclStmt:
			return true
		}
	}
	return false
}

func stmtDeclaresOuterVars(stmt ast.Stmt) bool {
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		return s.Tok == token.DEFINE
	case *ast.DeclStmt:
		return true
	default:
		return false
	}
}

func isBreakableControlStmt(stmt ast.Stmt) bool {
	switch stmt.(type) {
	case *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
		return true
	default:
		return false
	}
}

func (w *fileWeaver) wrapForGotoIfNeeded(prefix []ast.Stmt, stmt ast.Stmt, scope *funcScope) []ast.Stmt {
	if len(prefix) == 0 {
		return []ast.Stmt{stmt}
	}
	if scope.hasGoto() && stmtsContainDecl(prefix) && !stmtDeclaresOuterVars(stmt) {
		blockStmts := make([]ast.Stmt, 0, len(prefix)+1)
		blockStmts = append(blockStmts, prefix...)
		blockStmts = append(blockStmts, stmt)
		return []ast.Stmt{&ast.BlockStmt{List: blockStmts}}
	}
	out := make([]ast.Stmt, 0, len(prefix)+1)
	out = append(out, prefix...)
	out = append(out, stmt)
	return out
}

func (w *fileWeaver) weaveCallsInExpr(expr ast.Expr, scope *funcScope) []ast.Stmt {
	var calls []*ast.CallExpr
	collectUnconditionalCalls(expr, &calls)
	var guards []ast.Stmt
	for _, call := range calls {
		guards = append(guards, w.inspectAndWeaveCall(call, scope)...)
	}
	return guards
}

func (w *fileWeaver) weaveSingleStmt(stmt ast.Stmt, scope *funcScope) []ast.Stmt {
	switch s := stmt.(type) {
	case *ast.LabeledStmt:
		return w.weaveLabeledStmt(s, scope)
	case *ast.IfStmt:
		return w.weaveIfStmt(s, scope)
	case *ast.SwitchStmt:
		return w.weaveSwitchStmt(s, scope)
	case *ast.TypeSwitchStmt:
		return w.weaveTypeSwitchStmt(s, scope)
	}

	prefix := w.weaveStmtSinks(stmt, scope)
	w.updateLocalConsts(stmt, scope)
	w.weaveNestedBlocks(stmt, scope)
	return w.wrapForGotoIfNeeded(prefix, stmt, scope)
}

func (w *fileWeaver) weaveLabeledStmt(s *ast.LabeledStmt, scope *funcScope) []ast.Stmt {
	if s == nil {
		return nil
	}
	if s.Stmt == nil {
		return []ast.Stmt{s}
	}

	// For loops, switches, and selects, `break label` / `continue label` requires the label
	// to remain attached directly to the control statement.
	if isBreakableControlStmt(s.Stmt) {
		innerWoven := w.weaveSingleStmt(s.Stmt, scope)
		if len(innerWoven) == 1 {
			if innerWoven[0] == s.Stmt {
				return []ast.Stmt{s}
			}
			// If SwitchStmt/TypeSwitchStmt desugared into a BlockStmt whose last statement
			// is the original control statement, keep the label on that inner control statement
			// so `break label` stays valid.
			if blk, ok := innerWoven[0].(*ast.BlockStmt); ok && len(blk.List) > 0 && blk.List[len(blk.List)-1] == s.Stmt {
				blk.List[len(blk.List)-1] = &ast.LabeledStmt{
					Label: s.Label,
					Colon: s.Colon,
					Stmt:  s.Stmt,
				}
				return []ast.Stmt{blk}
			}
			s.Stmt = innerWoven[0]
			return []ast.Stmt{s}
		}
		prefix := innerWoven[:len(innerWoven)-1]
		s.Stmt = innerWoven[len(innerWoven)-1]
		if scope.hasGoto() && stmtsContainDecl(prefix) && !scope.gotoTargets[s.Label.Name] {
			blockStmts := make([]ast.Stmt, 0, len(prefix)+1)
			blockStmts = append(blockStmts, prefix...)
			blockStmts = append(blockStmts, s)
			return []ast.Stmt{&ast.BlockStmt{List: blockStmts}}
		}
		out := make([]ast.Stmt, 0, len(prefix)+1)
		out = append(out, prefix...)
		out = append(out, s)
		return out
	}

	innerWoven := w.weaveSingleStmt(s.Stmt, scope)
	if len(innerWoven) == 1 {
		s.Stmt = innerWoven[0]
		return []ast.Stmt{s}
	}
	if !stmtDeclaresOuterVars(s.Stmt) {
		// Keep label attached to a single guarded block so `goto label` still executes guards
		// and hoisted temporaries stay block-scoped.
		s.Stmt = &ast.BlockStmt{List: innerWoven}
		return []ast.Stmt{s}
	}
	prefix := innerWoven[:len(innerWoven)-1]
	s.Stmt = innerWoven[len(innerWoven)-1]
	out := make([]ast.Stmt, 0, len(prefix)+1)
	out = append(out, prefix...)
	out = append(out, s)
	return out
}

func (w *fileWeaver) weaveIfStmt(s *ast.IfStmt, scope *funcScope) []ast.Stmt {
	child := cloneScope(scope)

	var initPrefix []ast.Stmt
	if s.Init != nil {
		initPrefix = w.weaveStmtSinks(s.Init, scope)
		w.weaveEmbeddedFuncLits(s.Init, scope)
		w.updateLocalConsts(s.Init, child)
	}
	child.tempSeq = scope.tempSeq

	condPrefix := w.weaveCallsInExpr(s.Cond, child)
	w.weaveEmbeddedFuncLits(s.Cond, child)
	if s.Body != nil {
		w.weaveBlock(s.Body, child)
	}
	if s.Else != nil {
		if elseIf, ok := s.Else.(*ast.IfStmt); ok {
			elseBlock := &ast.BlockStmt{List: []ast.Stmt{elseIf}}
			w.weaveBlock(elseBlock, child)
			if len(elseBlock.List) == 1 {
				if blk, isBlk := elseBlock.List[0].(*ast.BlockStmt); isBlk {
					s.Else = blk
				} else if elseBlock.List[0] != elseIf {
					s.Else = elseBlock
				}
			} else if len(elseBlock.List) > 1 {
				s.Else = elseBlock
			}
		} else {
			w.weaveNestedBlocks(s.Else, child)
		}
	}
	scope.tempSeq = child.tempSeq

	if s.Init != nil && len(condPrefix) > 0 {
		initStmt := s.Init
		s.Init = nil
		blockStmts := make([]ast.Stmt, 0, len(initPrefix)+1+len(condPrefix)+1)
		blockStmts = append(blockStmts, initPrefix...)
		blockStmts = append(blockStmts, initStmt)
		blockStmts = append(blockStmts, condPrefix...)
		blockStmts = append(blockStmts, s)
		return []ast.Stmt{&ast.BlockStmt{List: blockStmts}}
	}

	prefix := append(initPrefix, condPrefix...)
	return w.wrapForGotoIfNeeded(prefix, s, scope)
}

func (w *fileWeaver) weaveSwitchStmt(s *ast.SwitchStmt, scope *funcScope) []ast.Stmt {
	child := cloneScope(scope)

	var initPrefix []ast.Stmt
	if s.Init != nil {
		initPrefix = w.weaveStmtSinks(s.Init, scope)
		w.weaveEmbeddedFuncLits(s.Init, scope)
		w.updateLocalConsts(s.Init, child)
	}
	child.tempSeq = scope.tempSeq

	tagPrefix := w.weaveCallsInExpr(s.Tag, child)
	w.weaveEmbeddedFuncLits(s.Tag, child)
	if s.Body != nil {
		for _, cc := range s.Body.List {
			if clause, ok := cc.(*ast.CaseClause); ok {
				tmp := &ast.BlockStmt{List: clause.Body}
				w.weaveBlock(tmp, child)
				clause.Body = tmp.List
			}
		}
	}
	scope.tempSeq = child.tempSeq

	if s.Init != nil && len(tagPrefix) > 0 {
		initStmt := s.Init
		s.Init = nil
		blockStmts := make([]ast.Stmt, 0, len(initPrefix)+1+len(tagPrefix)+1)
		blockStmts = append(blockStmts, initPrefix...)
		blockStmts = append(blockStmts, initStmt)
		blockStmts = append(blockStmts, tagPrefix...)
		blockStmts = append(blockStmts, s)
		return []ast.Stmt{&ast.BlockStmt{List: blockStmts}}
	}

	prefix := append(initPrefix, tagPrefix...)
	return w.wrapForGotoIfNeeded(prefix, s, scope)
}

func (w *fileWeaver) weaveTypeSwitchStmt(s *ast.TypeSwitchStmt, scope *funcScope) []ast.Stmt {
	child := cloneScope(scope)

	var initPrefix []ast.Stmt
	if s.Init != nil {
		initPrefix = w.weaveStmtSinks(s.Init, scope)
		w.weaveEmbeddedFuncLits(s.Init, scope)
		w.updateLocalConsts(s.Init, child)
	}
	child.tempSeq = scope.tempSeq

	var assignPrefix []ast.Stmt
	if s.Assign != nil {
		assignPrefix = w.weaveStmtSinks(s.Assign, child)
		w.weaveEmbeddedFuncLits(s.Assign, child)
		w.updateLocalConsts(s.Assign, child)
	}
	if s.Body != nil {
		for _, cc := range s.Body.List {
			if clause, ok := cc.(*ast.CaseClause); ok {
				tmp := &ast.BlockStmt{List: clause.Body}
				w.weaveBlock(tmp, child)
				clause.Body = tmp.List
			}
		}
	}
	scope.tempSeq = child.tempSeq

	if s.Init != nil && len(assignPrefix) > 0 {
		initStmt := s.Init
		s.Init = nil
		blockStmts := make([]ast.Stmt, 0, len(initPrefix)+1+len(assignPrefix)+1)
		blockStmts = append(blockStmts, initPrefix...)
		blockStmts = append(blockStmts, initStmt)
		blockStmts = append(blockStmts, assignPrefix...)
		blockStmts = append(blockStmts, s)
		return []ast.Stmt{&ast.BlockStmt{List: blockStmts}}
	}

	prefix := append(initPrefix, assignPrefix...)
	return w.wrapForGotoIfNeeded(prefix, s, scope)
}

func (w *fileWeaver) updateLocalConsts(stmt ast.Stmt, scope *funcScope) {
	switch s := stmt.(type) {
	case *ast.DeclStmt:
		gd, ok := s.Decl.(*ast.GenDecl)
		if !ok {
			return
		}
		switch gd.Tok {
		case token.CONST:
			collectConstGenDecl(gd, scope.consts)
		case token.VAR:
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, name := range vs.Names {
						delete(scope.consts, name.Name)
					}
				}
			}
		}
	case *ast.AssignStmt:
		if s.Tok == token.DEFINE {
			for _, lhs := range s.Lhs {
				removeShadowedExpr(lhs, scope)
			}
		}
	}
}

func (w *fileWeaver) weaveNestedBlocks(stmt ast.Stmt, scope *funcScope) {
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		w.weaveBlock(s, scope)
	case *ast.LabeledStmt:
		w.weaveNestedBlocks(s.Stmt, scope)
	case *ast.IfStmt:
		child := cloneScope(scope)
		if s.Init != nil {
			w.weaveEmbeddedFuncLits(s.Init, scope)
			w.updateLocalConsts(s.Init, child)
		}
		w.weaveEmbeddedFuncLits(s.Cond, child)
		if s.Body != nil {
			w.weaveBlock(s.Body, child)
		}
		if s.Else != nil {
			if elseIf, ok := s.Else.(*ast.IfStmt); ok {
				elseBlock := &ast.BlockStmt{List: []ast.Stmt{elseIf}}
				w.weaveBlock(elseBlock, child)
				if len(elseBlock.List) > 1 {
					s.Else = elseBlock
				}
			} else {
				w.weaveNestedBlocks(s.Else, child)
			}
		}
		scope.tempSeq = child.tempSeq
	case *ast.ForStmt:
		child := cloneScope(scope)
		if s.Init != nil {
			w.weaveEmbeddedFuncLits(s.Init, scope)
			w.updateLocalConsts(s.Init, child)
		}
		w.weaveEmbeddedFuncLits(s.Cond, child)
		if s.Post != nil {
			w.weaveEmbeddedFuncLits(s.Post, child)
		}
		w.weaveBlock(s.Body, child)
		scope.tempSeq = child.tempSeq
	case *ast.RangeStmt:
		child := cloneScope(scope)
		w.weaveEmbeddedFuncLits(s.X, scope)
		removeShadowedExpr(s.Key, child)
		removeShadowedExpr(s.Value, child)
		w.weaveBlock(s.Body, child)
		scope.tempSeq = child.tempSeq
	case *ast.SwitchStmt:
		child := cloneScope(scope)
		if s.Init != nil {
			w.weaveEmbeddedFuncLits(s.Init, scope)
			w.updateLocalConsts(s.Init, child)
		}
		w.weaveEmbeddedFuncLits(s.Tag, child)
		if s.Body != nil {
			for _, cc := range s.Body.List {
				if clause, ok := cc.(*ast.CaseClause); ok {
					tmp := &ast.BlockStmt{List: clause.Body}
					w.weaveBlock(tmp, child)
					clause.Body = tmp.List
				}
			}
		}
		scope.tempSeq = child.tempSeq
	case *ast.TypeSwitchStmt:
		child := cloneScope(scope)
		if s.Init != nil {
			w.weaveEmbeddedFuncLits(s.Init, scope)
			w.updateLocalConsts(s.Init, child)
		}
		if s.Assign != nil {
			w.weaveEmbeddedFuncLits(s.Assign, child)
			w.updateLocalConsts(s.Assign, child)
		}
		if s.Body != nil {
			for _, cc := range s.Body.List {
				if clause, ok := cc.(*ast.CaseClause); ok {
					tmp := &ast.BlockStmt{List: clause.Body}
					w.weaveBlock(tmp, child)
					clause.Body = tmp.List
				}
			}
		}
		scope.tempSeq = child.tempSeq
	case *ast.SelectStmt:
		if s.Body != nil {
			for _, cc := range s.Body.List {
				if clause, ok := cc.(*ast.CommClause); ok {
					clauseScope := cloneScope(scope)
					if clause.Comm != nil {
						w.weaveEmbeddedFuncLits(clause.Comm, scope)
						w.updateLocalConsts(clause.Comm, clauseScope)
					}
					tmp := &ast.BlockStmt{List: clause.Body}
					w.weaveBlock(tmp, clauseScope)
					clause.Body = tmp.List
					scope.tempSeq = clauseScope.tempSeq
				}
			}
		}
	default:
		w.weaveEmbeddedFuncLits(stmt, scope)
	}
}

// weaveEmbeddedFuncLits weaves any function literals embedded in expressions
// (e.g. http.HandlerFunc(func(...) { ... }), go func() { ... }(), defer func() { ... }()).
func (w *fileWeaver) weaveEmbeddedFuncLits(node ast.Node, scope *funcScope) {
	if node == nil {
		return
	}
	ast.Inspect(node, func(n ast.Node) bool {
		fl, ok := n.(*ast.FuncLit)
		if !ok {
			return true
		}
		litScope := w.buildFuncScope(fl.Type, nil, fl.Body, scope.consts)
		w.weaveBlock(fl.Body, litScope)
		return false
	})
}

func (w *fileWeaver) weaveStmtSinks(stmt ast.Stmt, scope *funcScope) []ast.Stmt {
	var calls []*ast.CallExpr
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		for _, rhs := range s.Rhs {
			collectUnconditionalCalls(rhs, &calls)
		}
	case *ast.ExprStmt:
		collectUnconditionalCalls(s.X, &calls)
	case *ast.ReturnStmt:
		for _, res := range s.Results {
			collectUnconditionalCalls(res, &calls)
		}
	case *ast.DeferStmt:
		collectUnconditionalCalls(s.Call, &calls)
	case *ast.GoStmt:
		collectUnconditionalCalls(s.Call, &calls)
	case *ast.SendStmt:
		collectUnconditionalCalls(s.Value, &calls)
	case *ast.LabeledStmt:
		return w.weaveStmtSinks(s.Stmt, scope)
	case *ast.IfStmt:
		if s.Init != nil {
			return w.weaveStmtSinks(s.Init, scope)
		}
		collectUnconditionalCalls(s.Cond, &calls)
	case *ast.ForStmt:
		if s.Init != nil {
			return w.weaveStmtSinks(s.Init, scope)
		}
	case *ast.RangeStmt:
		collectUnconditionalCalls(s.X, &calls)
	case *ast.SwitchStmt:
		if s.Init != nil {
			return w.weaveStmtSinks(s.Init, scope)
		}
		collectUnconditionalCalls(s.Tag, &calls)
	case *ast.TypeSwitchStmt:
		if s.Init != nil {
			return w.weaveStmtSinks(s.Init, scope)
		}
		if s.Assign != nil {
			return w.weaveStmtSinks(s.Assign, scope)
		}
	case *ast.DeclStmt:
		if gd, ok := s.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, val := range vs.Values {
						collectUnconditionalCalls(val, &calls)
					}
				}
			}
		}
	}

	var guards []ast.Stmt
	for _, call := range calls {
		guards = append(guards, w.inspectAndWeaveCall(call, scope)...)
	}
	return guards
}

// collectUnconditionalCalls walks expr in evaluation order to find direct and receiver-chained
// call expressions (such as db.QueryRowContext(ctx, q).Scan(&x) or exec.Command(c).CombinedOutput()),
// intentionally stopping at function literals and the short-circuited RHS of && / ||.
func collectUnconditionalCalls(expr ast.Expr, out *[]*ast.CallExpr) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		collectUnconditionalCalls(e.X, out)
	case *ast.UnaryExpr:
		collectUnconditionalCalls(e.X, out)
	case *ast.StarExpr:
		collectUnconditionalCalls(e.X, out)
	case *ast.TypeAssertExpr:
		collectUnconditionalCalls(e.X, out)
	case *ast.IndexExpr:
		collectUnconditionalCalls(e.X, out)
		collectUnconditionalCalls(e.Index, out)
	case *ast.SliceExpr:
		collectUnconditionalCalls(e.X, out)
		collectUnconditionalCalls(e.Low, out)
		collectUnconditionalCalls(e.High, out)
		collectUnconditionalCalls(e.Max, out)
	case *ast.SelectorExpr:
		collectUnconditionalCalls(e.X, out)
	case *ast.BinaryExpr:
		collectUnconditionalCalls(e.X, out)
		if e.Op != token.LAND && e.Op != token.LOR {
			collectUnconditionalCalls(e.Y, out)
		}
	case *ast.CallExpr:
		collectUnconditionalCalls(e.Fun, out)
		for _, arg := range e.Args {
			collectUnconditionalCalls(arg, out)
		}
		*out = append(*out, e)
	case *ast.CompositeLit:
		for _, elt := range e.Elts {
			collectUnconditionalCalls(elt, out)
		}
	case *ast.KeyValueExpr:
		collectUnconditionalCalls(e.Key, out)
		collectUnconditionalCalls(e.Value, out)
	}
}

func (w *fileWeaver) inspectAndWeaveCall(call *ast.CallExpr, scope *funcScope) []ast.Stmt {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil
	}

	// Never weave calls already targeting our own sinks guard package.
	if recvIdent, ok := sel.X.(*ast.Ident); ok && recvIdent.Name == w.sinksAlias {
		return nil
	}

	// 1. OS filesystem sinks (`os.Open`, `os.OpenFile`, `os.ReadFile`, `os.Create`, `os.WriteFile`).
	if recvIdent, ok := sel.X.(*ast.Ident); ok && w.osAlias != "" && recvIdent.Name == w.osAlias {
		return w.maybeWeaveFileCall(call, sel.Sel.Name, scope)
	}

	// 2. OS command exec sinks (`exec.CommandContext`, `exec.Command`).
	if recvIdent, ok := sel.X.(*ast.Ident); ok && w.execAlias != "" && recvIdent.Name == w.execAlias {
		return w.maybeWeaveExecCall(call, sel.Sel.Name, scope)
	}

	// 3. SQL database/sql sinks (`db.QueryContext`, `db.QueryRowContext`, `db.ExecContext`, `db.PrepareContext`, `db.Query`, ...).
	return w.maybeWeaveSQLCall(call, sel.Sel.Name, scope)
}

func (w *fileWeaver) maybeWeaveSQLCall(call *ast.CallExpr, method string, scope *funcScope) []ast.Stmt {
	var (
		ctxIdx        = -1
		queryIdx      = -1
		parameterized bool
	)

	switch method {
	case "QueryContext", "QueryRowContext", "ExecContext":
		if len(call.Args) < 2 {
			return nil
		}
		ctxIdx = 0
		queryIdx = 1
		parameterized = len(call.Args) > 2
	case "PrepareContext":
		if len(call.Args) < 2 {
			return nil
		}
		ctxIdx = 0
		queryIdx = 1
		parameterized = true
	case "Query", "QueryRow", "Exec":
		if len(call.Args) < 1 {
			return nil
		}
		queryIdx = 0
		parameterized = len(call.Args) > 1
	case "Prepare":
		if len(call.Args) < 1 {
			return nil
		}
		queryIdx = 0
		parameterized = true
	default:
		return nil
	}

	w.stats.TotalSinks++
	if IsStaticConstantExpr(call.Args[queryIdx], scope.consts) {
		w.stats.SkippedConstants++
		return nil
	}

	w.stats.WovenDynamic++
	w.stats.WovenSQL++

	var prefix []ast.Stmt
	ctxExpr, ctxHoist := w.resolveAndHoistCtxExpr(call, ctxIdx, scope)
	if ctxHoist != nil {
		prefix = append(prefix, ctxHoist)
	}
	queryExpr, hoist := hoistIfComplex(call.Args[queryIdx], scope, "SQL")
	if hoist != nil {
		prefix = append(prefix, hoist)
		call.Args[queryIdx] = queryExpr
	}

	guardCall := &ast.CallExpr{
		Fun: &ast.SelectorExpr{
			X:   ast.NewIdent(w.sinksAlias),
			Sel: ast.NewIdent("GuardSQLAny"),
		},
		Args: []ast.Expr{
			ctxExpr,
			queryExpr,
			ast.NewIdent(strconv.FormatBool(parameterized)),
		},
	}
	prefix = append(prefix, buildGuardIfStmt(guardCall, scope))
	return prefix
}

func (w *fileWeaver) maybeWeaveFileCall(call *ast.CallExpr, method string, scope *funcScope) []ast.Stmt {
	var writeExpr ast.Expr
	switch method {
	case "Open", "ReadFile":
		if len(call.Args) < 1 {
			return nil
		}
		writeExpr = ast.NewIdent("false")
	case "Create", "WriteFile":
		if len(call.Args) < 1 {
			return nil
		}
		writeExpr = ast.NewIdent("true")
	case "OpenFile":
		if len(call.Args) < 2 {
			return nil
		}
	default:
		return nil
	}

	w.stats.TotalSinks++
	if IsStaticConstantExpr(call.Args[0], scope.consts) {
		w.stats.SkippedConstants++
		return nil
	}

	w.stats.WovenDynamic++
	w.stats.WovenFile++

	var prefix []ast.Stmt
	pathExpr, hoist := hoistIfComplex(call.Args[0], scope, "Path")
	if hoist != nil {
		prefix = append(prefix, hoist)
		call.Args[0] = pathExpr
	}

	if method == "OpenFile" {
		// Hoist flags expression so side-effecting flag expressions are never evaluated twice.
		flagsExpr, flagsHoist := hoistIfComplex(call.Args[1], scope, "Flags")
		if flagsHoist != nil {
			prefix = append(prefix, flagsHoist)
			call.Args[1] = flagsExpr
		}
		writeExpr = &ast.CallExpr{
			Fun: &ast.SelectorExpr{
				X:   ast.NewIdent(w.sinksAlias),
				Sel: ast.NewIdent("IsWriteFlag"),
			},
			Args: []ast.Expr{flagsExpr},
		}
	}

	ctxExpr, _ := w.resolveAndHoistCtxExpr(call, -1, scope)
	guardCall := &ast.CallExpr{
		Fun: &ast.SelectorExpr{
			X:   ast.NewIdent(w.sinksAlias),
			Sel: ast.NewIdent("GuardOpen"),
		},
		Args: []ast.Expr{
			ctxExpr,
			pathExpr,
			writeExpr,
		},
	}
	prefix = append(prefix, buildGuardIfStmt(guardCall, scope))
	return prefix
}

func (w *fileWeaver) maybeWeaveExecCall(call *ast.CallExpr, method string, scope *funcScope) []ast.Stmt {
	var (
		ctxIdx  = -1
		nameIdx = -1
	)
	switch method {
	case "CommandContext":
		if len(call.Args) < 2 {
			return nil
		}
		ctxIdx = 0
		nameIdx = 1
	case "Command":
		if len(call.Args) < 1 {
			return nil
		}
		nameIdx = 0
	default:
		return nil
	}

	w.stats.TotalSinks++
	allConst := call.Ellipsis == token.NoPos
	if allConst {
		for i := nameIdx; i < len(call.Args); i++ {
			if !IsStaticConstantExpr(call.Args[i], scope.consts) {
				allConst = false
				break
			}
		}
	}
	if allConst {
		w.stats.SkippedConstants++
		return nil
	}

	w.stats.WovenDynamic++
	w.stats.WovenExec++

	var prefix []ast.Stmt
	ctxExpr, ctxHoist := w.resolveAndHoistCtxExpr(call, ctxIdx, scope)
	if ctxHoist != nil {
		prefix = append(prefix, ctxHoist)
	}

	// Never hoist a single CallExpr argument in variadic exec.Command(fn()) as a single variable,
	// because fn() may return multiple values (e.g. (string, string)) forwarded directly into
	// exec.Command(name string, arg ...string). Use CommandGuard.Check(fn()) to preserve exact
	// Go multi-value call semantics while still guarding the evaluated arguments once.
	if method == "Command" && len(call.Args) == 1 && call.Ellipsis == token.NoPos {
		if _, isCall := call.Args[0].(*ast.CallExpr); isCall {
			nameTmp := scope.nextTemp("CmdName")
			argsTmp := scope.nextTemp("CmdArgs")
			errTmp := scope.nextTemp("CmdErr")
			checkCall := &ast.CallExpr{
				Fun: &ast.SelectorExpr{
					X: &ast.CallExpr{
						Fun: &ast.SelectorExpr{
							X:   ast.NewIdent(w.sinksAlias),
							Sel: ast.NewIdent("WithCommandGuard"),
						},
						Args: []ast.Expr{ctxExpr},
					},
					Sel: ast.NewIdent("Check"),
				},
				Args: []ast.Expr{call.Args[0]},
			}
			assign := &ast.AssignStmt{
				Lhs: []ast.Expr{
					ast.NewIdent(nameTmp),
					ast.NewIdent(argsTmp),
					ast.NewIdent(errTmp),
				},
				Tok: token.DEFINE,
				Rhs: []ast.Expr{checkCall},
			}
			errCheck := buildErrCheckIfStmt(ast.NewIdent(errTmp), scope)
			prefix = append(prefix, assign, errCheck)

			ellipsisPos := call.Rparen
			if !ellipsisPos.IsValid() {
				ellipsisPos = token.Pos(1)
			}
			call.Args = []ast.Expr{ast.NewIdent(nameTmp), ast.NewIdent(argsTmp)}
			call.Ellipsis = ellipsisPos
			return prefix
		}
	}

	guardArgs := make([]ast.Expr, 0, len(call.Args)-nameIdx+1)
	guardArgs = append(guardArgs, ctxExpr)

	for i := nameIdx; i < len(call.Args); i++ {
		argExpr, hoist := hoistIfComplex(call.Args[i], scope, "Arg")
		if hoist != nil {
			prefix = append(prefix, hoist)
			call.Args[i] = argExpr
		}
		guardArgs = append(guardArgs, argExpr)
	}

	guardCall := &ast.CallExpr{
		Fun: &ast.SelectorExpr{
			X:   ast.NewIdent(w.sinksAlias),
			Sel: ast.NewIdent("GuardCommand"),
		},
		Args:     guardArgs,
		Ellipsis: call.Ellipsis,
	}
	prefix = append(prefix, buildGuardIfStmt(guardCall, scope))
	return prefix
}

func (w *fileWeaver) resolveAndHoistCtxExpr(call *ast.CallExpr, ctxIdx int, scope *funcScope) (ast.Expr, ast.Stmt) {
	if ctxIdx >= 0 && ctxIdx < len(call.Args) {
		ctxExpr, hoist := hoistIfComplex(call.Args[ctxIdx], scope, "Ctx")
		if hoist != nil {
			call.Args[ctxIdx] = ctxExpr
		}
		return ctxExpr, hoist
	}
	if scope.ctxIdent != "" {
		return ast.NewIdent(scope.ctxIdent), nil
	}
	return ast.NewIdent("nil"), nil
}

// hoistIfComplex lifts non-trivial expressions (such as fmt.Sprintf(...)) into a temporary
// variable so the expression is evaluated once and the exact checked value reaches the sink.
func hoistIfComplex(expr ast.Expr, scope *funcScope, label string) (ast.Expr, ast.Stmt) {
	switch expr.(type) {
	case *ast.Ident, *ast.BasicLit:
		return expr, nil
	}
	tmpName := scope.nextTemp(label)
	tmpIdent := ast.NewIdent(tmpName)
	assign := &ast.AssignStmt{
		Lhs: []ast.Expr{tmpIdent},
		Tok: token.DEFINE,
		Rhs: []ast.Expr{expr},
	}
	return ast.NewIdent(tmpName), assign
}

func buildGuardIfStmt(guardCall *ast.CallExpr, scope *funcScope) *ast.IfStmt {
	errIdent := ast.NewIdent("_xdrErr")
	ifStmt := buildErrCheckIfStmt(errIdent, scope)
	ifStmt.Init = &ast.AssignStmt{
		Lhs: []ast.Expr{errIdent},
		Tok: token.DEFINE,
		Rhs: []ast.Expr{guardCall},
	}
	return ifStmt
}

func buildErrCheckIfStmt(errIdent *ast.Ident, scope *funcScope) *ast.IfStmt {
	var bodyStmts []ast.Stmt
	if scope.returnsError {
		results := make([]ast.Expr, len(scope.returnTypes))
		for i := range len(scope.returnTypes) - 1 {
			zeroVar := fmt.Sprintf("_xdrZero%d", i)
			bodyStmts = append(bodyStmts, &ast.DeclStmt{
				Decl: &ast.GenDecl{
					Tok: token.VAR,
					Specs: []ast.Spec{
						&ast.ValueSpec{
							Names: []*ast.Ident{ast.NewIdent(zeroVar)},
							Type:  scope.returnTypes[i],
						},
					},
				},
			})
			results[i] = ast.NewIdent(zeroVar)
		}
		results[len(results)-1] = errIdent
		bodyStmts = append(bodyStmts, &ast.ReturnStmt{Results: results})
	} else {
		// Inside void / non-error handlers (e.g. http.HandlerFunc), raise surgical *BlockedError
		// recovered cleanly into HTTP 403/503 by raspctx.Middleware.
		bodyStmts = append(bodyStmts, &ast.ExprStmt{
			X: &ast.CallExpr{
				Fun:  ast.NewIdent("panic"),
				Args: []ast.Expr{errIdent},
			},
		})
	}

	return &ast.IfStmt{
		Cond: &ast.BinaryExpr{
			X:  errIdent,
			Op: token.NEQ,
			Y:  ast.NewIdent("nil"),
		},
		Body: &ast.BlockStmt{
			List: bodyStmts,
		},
	}
}
