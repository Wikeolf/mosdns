package doh

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBoundedExchangeWaitsForCanceledBodyClose(t *testing.T) {
	started := make(chan struct{})
	closed := make(chan struct{})
	released := make(chan struct{})
	u, err := NewUpstream("https://resolver.test/dns-query", roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if !query_context.IsBoundedWork(req.Context()) {
			t.Error("bounded marker lost")
		}
		close(started)
		return &http.Response{StatusCode: 200, Body: &cancelBody{ctx: req.Context(), closed: closed, release: released}}, nil
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(query_context.WithBoundedWork(context.Background()))
	defer cancel()
	result := make(chan error, 1)
	q := make([]byte, 12)
	go func() {
		r, err := u.ExchangeContext(ctx, q)
		if r != nil {
			pool.ReleaseBuf(r)
			t.Error("unexpected response")
		}
		result <- err
	}()
	<-started
	cancel()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("didn't reach body cleanup")
	}
	select {
	case err := <-result:
		t.Fatalf("returned before body cleanup completed: %v", err)
	case <-time.After(10 * time.Millisecond):
	}
	close(released)
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("exchange failed to return")
	}
}

type cancelBody struct {
	ctx     context.Context
	closed  chan struct{}
	release chan struct{}
}

func (b *cancelBody) Read(_ []byte) (int, error) { <-b.ctx.Done(); return 0, b.ctx.Err() }
func (b *cancelBody) Close() error               { close(b.closed); <-b.release; return nil }

func TestBoundedExchangeRestoresDNSID(t *testing.T) {
	u, err := NewUpstream("https://resolver.test", roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(make([]byte, 12))))}, nil
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q, 1234)
	ctx := query_context.WithBoundedWork(context.Background())
	r, err := u.ExchangeContext(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.ReleaseBuf(r)
	if binary.BigEndian.Uint16(*r) != 1234 || binary.BigEndian.Uint16(q) != 1234 {
		t.Fatal("query ID lost or mutated")
	}
}

// net/http explicitly strips the original request's cancellation and may
// invoke a dial after the request has already returned.
func TestBoundedDialScopeJoinsDetachedDialAndRejectsLateDial(t *testing.T) {
	started := make(chan context.Context, 1)
	release := make(chan struct{})
	finished := make(chan struct{})
	late := make(chan context.Context, 1)
	u, err := NewUpstream("https://resolver.test", roundTripFunc(func(req *http.Request) (*http.Response, error) {
		detached := context.WithoutCancel(req.Context())
		late <- detached
		go func() {
			ctx, finish, err := BeginBoundedDial(detached)
			if err != nil {
				t.Error(err)
				return
			}
			defer close(finished)
			defer finish()
			started <- ctx
			<-ctx.Done()
			<-release
		}()
		<-req.Context().Done()
		return nil, req.Context().Err()
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(query_context.WithBoundedWork(context.Background()))
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := u.ExchangeContext(ctx, make([]byte, 12))
		result <- err
	}()
	dialCtx := <-started
	cancel()
	select {
	case <-dialCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("detached dial did not inherit cancellation")
	}
	select {
	case err := <-result:
		t.Fatalf("returned before dial joined: %v", err)
	case <-time.After(10 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("wrong error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("did not return")
	}
	<-finished
	if _, finish, err := BeginBoundedDial(<-late); err == nil {
		finish()
		t.Fatal("late detached dial entered after scope closed")
	}
}
