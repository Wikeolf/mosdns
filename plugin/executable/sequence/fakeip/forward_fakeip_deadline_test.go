package fakeip

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
)

func TestForwardFakeIPLearnSuccessfulWinnerAfterCleanupDeadline(t *testing.T) {
	f := fixture(t, Args{MaxLearnTTL: 1}, nil, func(ctx context.Context, q *query_context.Context) error {
		// Model an upstream winner obtained immediately, followed by
		// cancellation-aware sibling cleanup that completes at its deadline.
		if err := answerWith(60, "192.0.2.1")(ctx, q); err != nil {
			return err
		}
		if query_context.IsBoundedWork(ctx) {
			<-ctx.Done()
		}
		return nil
	}, nil, nil)
	f.plugin.learnTimeout = 100 * time.Millisecond
	base := time.Now()
	var ns atomic.Int64
	f.plugin.cache.now = func() time.Time { return base.Add(time.Duration(ns.Load())) }

	expectAddress(t, f, newQ("late-winner.test", dns.TypeA), "198.18.0.1")
	awaitIdle(t, f)
	awaitCache(t, f, 1, 0)
	expectAddress(t, f, newQ("late-winner.test", dns.TypeA), "192.0.2.1")
	// After the 100ms cleanup, a full new 1s lifetime would be incorrect.
	ns.Store(int64(950 * time.Millisecond))
	real, fake := f.plugin.cache.counts()
	if real != 0 || fake != 0 {
		t.Fatal("late classification TTL was not aged")
	}
}

func TestForwardFakeIPShutdownRejectsLateSuccess(t *testing.T) {
	started := make(chan struct{})
	f := fixture(t, Args{}, nil, func(ctx context.Context, q *query_context.Context) error {
		if err := answerWith(60, "192.0.2.1")(ctx, q); err != nil {
			return err
		}
		close(started)
		<-ctx.Done()
		return nil
	}, nil, nil)
	expectAddress(t, f, newQ("shutdown-winner.test", dns.TypeA), "198.18.0.1")
	awaitSignal(t, started, "winning real response before cleanup")
	if err := f.plugin.Close(); err != nil {
		t.Fatal(err)
	}
	if f.plugin.cache.len() != 0 {
		t.Fatal("learned during service shutdown")
	}
}
