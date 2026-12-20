package detectors

import (
	"context"
	"fmt"
	htmltmpl "html/template"
	"strings"
	texttmpl "text/template"
	"text/template/parse"

	"xdr/planes/app/rasp-go/raspctx"
)

// VMEvaluator adjudicates Path B Go-native detector findings against the XDR policy engine.
type VMEvaluator interface {
	ReportVMDetection(
		ctx context.Context,
		scope *raspctx.RequestScope,
		report raspctx.VMDetectionReport,
	) (raspctx.Verdict, error)
}

var dangerousTemplateMethods = map[string]struct{}{
	"call":         {},
	"methodbyname": {},
	"fieldbyname":  {},
	"exec":         {},
	"command":      {},
	"run":          {},
	"startprocess": {},
	"open":         {},
	"openfile":     {},
	"readfile":     {},
	"writefile":    {},
	"remove":       {},
	"removeall":    {},
	"create":       {},
	"system":       {},
	"shell":        {},
	"eval":         {},
	"getenv":       {},
	"environ":      {},
	"lookupenv":    {},
	"getwd":        {},
	"chdir":        {},
	"exit":         {},
	"fatal":        {},
}

var sensitiveTemplateFields = map[string]struct{}{
	"password":    {},
	"passwd":      {},
	"secret":      {},
	"secretkey":   {},
	"privatekey":  {},
	"apikey":      {},
	"accesskey":   {},
	"token":       {},
	"authtoken":   {},
	"credentials": {},
	"env":         {},
	"config":      {},
	"databaseurl": {},
	"dsn":         {},
}

type templateFinding struct {
	detectorID string
	summary    string
	evidence   string
}

// CheckTemplate parses tmplSrc with Go's default "{{" / "}}" delimiters and detects
// dangerous method invocations (`call`, `Exec`, `MethodByName`, `Open`, `Getenv`, ...),
// variable-chained method/field traversals (`{{$x.Exec "id"}}`, `{{$.Secret}}`),
// sensitive credential/environment field traversals, and tainted template action injections.
// Findings are submitted to Wasm on Path B (`ReportVMDetection`) for policy adjudication.
func CheckTemplate(ctx context.Context, eval VMEvaluator, tmplSrc string) error {
	return CheckTemplateWithDelims(ctx, eval, tmplSrc, "", "")
}

// CheckTemplateWithDelims parses tmplSrc using optional custom left/right action delimiters
// (empty strings default to "{{" and "}}") and performs full SSTI AST and taint checks.
func CheckTemplateWithDelims(
	ctx context.Context,
	eval VMEvaluator,
	tmplSrc string,
	leftDelim string,
	rightDelim string,
) error {
	if strings.TrimSpace(tmplSrc) == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	scope := raspctx.FromContext(ctx)

	finding := inspectTemplateAST(tmplSrc, leftDelim, rightDelim, scope)
	if finding == nil {
		return nil
	}

	if eval == nil {
		return &raspctx.BlockedError{
			Verdict: raspctx.Verdict{
				Action:     raspctx.VerdictBlockRequest,
				HTTPStatus: 403,
				Flags:      raspctx.VerdictFlagShouldBlock | raspctx.VerdictFlagEmitEvent,
				RuleID:     finding.detectorID,
				IOAID:      "IOA-APP-GO-VM01",
				ClassUID:   raspctx.OCSFClassRASPDetection,
			},
			Message: finding.summary,
		}
	}

	verdict, err := eval.ReportVMDetection(ctx, scope, raspctx.VMDetectionReport{
		Runtime:        "golang",
		DetectorID:     finding.detectorID,
		Category:       "ssti",
		HighConfidence: true,
		Summary:        finding.summary,
		Evidence:       finding.evidence,
		StackFrames:    captureStackFrames(3, 6),
	})
	if err != nil {
		return nil
	}
	if verdict.ShouldBlock() {
		return &raspctx.BlockedError{
			Verdict: verdict,
			Message: finding.summary,
		}
	}
	return nil
}

// SafeParseTextTemplate validates tmplSrc via CheckTemplate before compiling a text/template.Template.
func SafeParseTextTemplate(
	ctx context.Context,
	eval VMEvaluator,
	name string,
	tmplSrc string,
	funcs texttmpl.FuncMap,
) (*texttmpl.Template, error) {
	if err := CheckTemplate(ctx, eval, tmplSrc); err != nil {
		return nil, err
	}
	t := texttmpl.New(name)
	if funcs != nil {
		t = t.Funcs(funcs)
	}
	return t.Parse(tmplSrc)
}

// SafeParseHTMLTemplate validates tmplSrc via CheckTemplate before compiling an html/template.Template.
func SafeParseHTMLTemplate(
	ctx context.Context,
	eval VMEvaluator,
	name string,
	tmplSrc string,
	funcs htmltmpl.FuncMap,
) (*htmltmpl.Template, error) {
	if err := CheckTemplate(ctx, eval, tmplSrc); err != nil {
		return nil, err
	}
	t := htmltmpl.New(name)
	if funcs != nil {
		t = t.Funcs(funcs)
	}
	return t.Parse(tmplSrc)
}

func inspectTemplateAST(tmplSrc, leftDelim, rightDelim string, scope *raspctx.RequestScope) *templateFinding {
	// Parse with Parse(..., parse.SkipFuncCheck) so arbitrary custom functions still parse into AST nodes.
	tree := parse.New("xdr-check")
	tree.Mode = parse.SkipFuncCheck
	treeSet := make(map[string]*parse.Tree)
	if _, err := tree.Parse(tmplSrc, leftDelim, rightDelim, treeSet); err != nil {
		// Unparseable templates cannot execute, unless tainted action delimiters are injected.
		return checkTaintedTemplateInjection(tmplSrc, leftDelim, rightDelim, scope)
	}

	for _, t := range treeSet {
		if t == nil || t.Root == nil {
			continue
		}
		if f := walkTemplateNode(t.Root); f != nil {
			return f
		}
	}

	return checkTaintedTemplateInjection(tmplSrc, leftDelim, rightDelim, scope)
}

func walkTemplateNode(node parse.Node) *templateFinding {
	if node == nil {
		return nil
	}
	switch n := node.(type) {
	case *parse.ListNode:
		if n == nil {
			return nil
		}
		for _, child := range n.Nodes {
			if f := walkTemplateNode(child); f != nil {
				return f
			}
		}
	case *parse.ActionNode:
		return walkTemplateNode(n.Pipe)
	case *parse.PipeNode:
		if n == nil {
			return nil
		}
		for _, cmd := range n.Cmds {
			if f := walkTemplateNode(cmd); f != nil {
				return f
			}
		}
	case *parse.CommandNode:
		if n == nil {
			return nil
		}
		for _, arg := range n.Args {
			if f := walkTemplateNode(arg); f != nil {
				return f
			}
		}
	case *parse.IdentifierNode:
		lower := strings.ToLower(n.Ident)
		if _, bad := dangerousTemplateMethods[lower]; bad {
			detID := "go.template.dangerous_method"
			if lower == "call" {
				detID = "go.template.dangerous_call"
			}
			return &templateFinding{
				detectorID: detID,
				summary:    fmt.Sprintf("dangerous template identifier %q invoked", n.Ident),
				evidence:   n.String(),
			}
		}
	case *parse.FieldNode:
		if f := checkIdentChain(n.Ident, n.String()); f != nil {
			return f
		}
	case *parse.VariableNode:
		if len(n.Ident) > 1 {
			if f := checkIdentChain(n.Ident[1:], n.String()); f != nil {
				return f
			}
		}
	case *parse.ChainNode:
		if f := walkTemplateNode(n.Node); f != nil {
			return f
		}
		if f := checkIdentChain(n.Field, n.String()); f != nil {
			return f
		}
	case *parse.IfNode:
		if f := walkTemplateNode(n.Pipe); f != nil {
			return f
		}
		if f := walkTemplateNode(n.List); f != nil {
			return f
		}
		return walkTemplateNode(n.ElseList)
	case *parse.RangeNode:
		if f := walkTemplateNode(n.Pipe); f != nil {
			return f
		}
		if f := walkTemplateNode(n.List); f != nil {
			return f
		}
		return walkTemplateNode(n.ElseList)
	case *parse.WithNode:
		if f := walkTemplateNode(n.Pipe); f != nil {
			return f
		}
		if f := walkTemplateNode(n.List); f != nil {
			return f
		}
		return walkTemplateNode(n.ElseList)
	case *parse.TemplateNode:
		return walkTemplateNode(n.Pipe)
	}
	return nil
}

func checkIdentChain(idents []string, raw string) *templateFinding {
	for _, seg := range idents {
		lower := strings.ToLower(seg)
		if _, bad := dangerousTemplateMethods[lower]; bad {
			return &templateFinding{
				detectorID: "go.template.dangerous_method",
				summary:    fmt.Sprintf("dangerous template method/field %q referenced in %s", seg, raw),
				evidence:   raw,
			}
		}
		if _, sens := sensitiveTemplateFields[lower]; sens {
			return &templateFinding{
				detectorID: "go.template.sensitive_field",
				summary:    fmt.Sprintf("sensitive field %q traversed in template expression %s", seg, raw),
				evidence:   raw,
			}
		}
	}
	return nil
}

func checkTaintedTemplateInjection(tmplSrc, leftDelim, rightDelim string, scope *raspctx.RequestScope) *templateFinding {
	if scope == nil {
		return nil
	}
	if leftDelim == "" {
		leftDelim = "{{"
	}
	if rightDelim == "" {
		rightDelim = "}}"
	}
	minLen := len(leftDelim) + len(rightDelim)
	for _, p := range scope.ParamValues {
		if len(p) >= minLen && strings.Contains(p, leftDelim) && strings.Contains(p, rightDelim) && strings.Contains(tmplSrc, p) {
			return &templateFinding{
				detectorID: "go.template.tainted_expression",
				summary:    "user request parameter injected Go template action delimiters",
				evidence:   p,
			}
		}
	}
	return nil
}
