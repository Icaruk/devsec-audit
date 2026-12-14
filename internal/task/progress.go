package task

import (
	"context"
)

// Progress flows through the context so stages deep in the pipeline (extract
// collectors, audit sources) can report without knowing about the runner or
// the GUI.
type progressKey struct{}

// ProgressFn is called on every stage/item transition. done=false marks the
// start of work on an item, done=true marks it finished.
type ProgressFn = func(stage, item string, done bool)

// withProgress attaches a progress callback to the context. A nil fn is
// allowed and makes notify a no-op (the CLI path).
func withProgress(ctx context.Context, fn ProgressFn) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, progressKey{}, ProgressFn(fn))
}

// notify reports a stage/item transition if anyone is listening.
func notify(ctx context.Context, stage, item string, done bool) {
	if fn, ok := ctx.Value(progressKey{}).(ProgressFn); ok && fn != nil {
		fn(stage, item, done)
	}
}
