package sinks

import (
	"context"
	"os/exec"

	"xdr/planes/app/rasp-go/raspctx"
)

// CommandEvaluator evaluates OS command and argv[] flag injection payloads.
type CommandEvaluator interface {
	EvalCommand(
		ctx context.Context,
		scope *raspctx.RequestScope,
		program string,
		args []string,
		viaShell bool,
	) (raspctx.Verdict, error)
}

// GuardCommand checks a dynamic command execution using the process-wide default evaluator.
// Intended for code woven at compile time by xdr-go-weaver.
func GuardCommand(ctx context.Context, program string, args ...string) error {
	eval := Default()
	if eval == nil {
		return nil
	}
	return CheckCommand(ctx, eval, program, args, false)
}

// CommandGuard binds a context.Context so variadic multi-value calls such as
// exec.Command(multiReturnFn()) can be checked without breaking Go's multi-value call rules.
type CommandGuard struct {
	ctx context.Context
}

// WithCommandGuard returns a CommandGuard bound to ctx.
func WithCommandGuard(ctx context.Context) CommandGuard {
	return CommandGuard{ctx: ctx}
}

// Check evaluates program and args via GuardCommand and returns them for forwarding
// to os/exec.Command(name, args...).
func (g CommandGuard) Check(program string, args ...string) (string, []string, error) {
	return program, args, GuardCommand(g.ctx, program, args...)
}

// CheckCommand evaluates a command invocation (shell launcher or direct execve argv[])
// against the XDR AppSec engine before the child process is spawned.
func CheckCommand(
	ctx context.Context,
	eval CommandEvaluator,
	program string,
	args []string,
	viaShell bool,
) error {
	if eval == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	scope := raspctx.FromContext(ctx)
	verdict, err := eval.EvalCommand(ctx, scope, program, args, viaShell)
	if err != nil {
		return nil
	}
	if verdict.ShouldBlock() {
		return &raspctx.BlockedError{
			Verdict: verdict,
			Message: "command execution sink blocked",
		}
	}
	return nil
}

// CommandContext validates name and args for shell injection and dangerous argv[] flags
// before constructing an *exec.Cmd via os/exec.CommandContext.
func CommandContext(ctx context.Context, eval CommandEvaluator, name string, args ...string) (*exec.Cmd, error) {
	if err := CheckCommand(ctx, eval, name, args, false); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return exec.CommandContext(ctx, name, args...), nil
}

// ShellCommandContext validates shellCmd with viaShell=true before constructing `sh -c <shellCmd>`.
func ShellCommandContext(ctx context.Context, eval CommandEvaluator, shellCmd string) (*exec.Cmd, error) {
	if err := CheckCommand(ctx, eval, shellCmd, nil, true); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return exec.CommandContext(ctx, "sh", "-c", shellCmd), nil
}
