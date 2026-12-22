package query_context

import "context"

type boundedWorkKey struct{}

// WithBoundedWork opts a query's execution chain into cancellation-aware,
// joined upstream work. It marks callers that own background concurrency
// limits and cannot release their slots while detached query workers remain.
// Ordinary foreground callers retain the default resolver behaviour.
func WithBoundedWork(ctx context.Context) context.Context {
	return context.WithValue(ctx, boundedWorkKey{}, true)
}

// IsBoundedWork reports whether the caller requires bounded work semantics.
// A context derived normally from a marked parent preserves this signal.
func IsBoundedWork(ctx context.Context) bool {
	bounded, _ := ctx.Value(boundedWorkKey{}).(bool)
	return bounded
}
