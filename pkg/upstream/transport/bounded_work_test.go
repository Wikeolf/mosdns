package transport

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/dnsutils"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
)

func boundedQuery(t *testing.T) []byte {
	t.Helper()
	q := new(dns.Msg).SetQuestion("test.", dns.TypeA)
	b, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func waitBounded[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("work did not finish")
	}
	var zero T
	return zero
}

func assertStillWorking(t *testing.T, ch <-chan error) {
	t.Helper()
	select {
	case err := <-ch:
		t.Fatalf("returned before owned work finished: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
}

// Simulate a dialer with non-instantaneous cancellation cleanup. The bounded
// caller retains ownership until its synchronous dial really returns.
func TestBoundedReuseJoinsCanceledDial(t *testing.T) {
	started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	rt := NewReuseConnTransport(ReuseConnOpts{
		DialContext: func(ctx context.Context) (NetConn, error) {
			close(started)
			<-ctx.Done()
			close(canceled)
			<-release
			return nil, ctx.Err()
		},
	})
	defer rt.Close()
	ctx, cancel := context.WithCancel(query_context.WithBoundedWork(context.Background()))
	defer cancel()
	q := boundedQuery(t)
	errs := make(chan error, 1)
	go func() { _, err := rt.ExchangeContext(ctx, q); errs <- err }()
	waitBounded(t, started)
	cancel()
	waitBounded(t, canceled)
	// On test failure, release the dial worker before cleanup.
	var releaseOnce sync.Once
	finish := func() { releaseOnce.Do(func() { close(release) }) }
	defer finish()
	assertStillWorking(t, errs)
	finish()
	if err := waitBounded(t, errs); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// A real framed DNS exchange over an in-memory duplex connection avoids
// requiring a listening socket, so it also runs under filesystem-only sandbox.
func echoDNSPeer(c net.Conn) {
	defer c.Close()
	for {
		raw, err := dnsutils.ReadRawMsgFromTCP(c)
		if err != nil {
			return
		}
		framed, err := copyMsgWithLenHdr(*raw)
		pool.ReleaseBuf(raw)
		if err != nil {
			return
		}
		// Allow the unbuffered pipelined exchange to begin waiting after its write.
		time.Sleep(time.Millisecond)
		_, err = c.Write(*framed)
		pool.ReleaseBuf(framed)
		if err != nil {
			return
		}
	}
}

func TestBoundedReuseCancellationKeepsOrdinaryPool(t *testing.T) {
	var dials atomic.Int32
	started, peerClosed := make(chan struct{}), make(chan struct{})
	rt := NewReuseConnTransport(ReuseConnOpts{
		DialContext: func(ctx context.Context) (NetConn, error) {
			client, server := net.Pipe()
			if dials.Add(1) == 1 {
				go echoDNSPeer(server)
			} else {
				go func() {
					defer server.Close()
					defer close(peerClosed)
					raw, err := dnsutils.ReadRawMsgFromTCP(server)
					if err != nil {
						return
					}
					pool.ReleaseBuf(raw)
					close(started)
					var one [1]byte
					_, _ = server.Read(one[:]) // unblock when dedicated connection closes
				}()
			}
			return client, nil
		},
	})
	defer rt.Close()
	q := boundedQuery(t)
	normalCtx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	exchangeNormal := func() {
		r, err := rt.ExchangeContext(normalCtx, q)
		if err != nil {
			t.Fatal(err)
		}
		pool.ReleaseBuf(r)
	}
	exchangeNormal()
	ctx, cancel := context.WithCancel(query_context.WithBoundedWork(context.Background()))
	defer cancel()
	errs := make(chan error, 1)
	go func() { _, err := rt.ExchangeContext(ctx, q); errs <- err }()
	waitBounded(t, started)
	cancel()
	if err := waitBounded(t, errs); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	waitBounded(t, peerClosed)
	exchangeNormal() // original pooled connection must still be healthy
	if dials.Load() != 2 {
		t.Fatalf("ordinary connection was not preserved: %d dials", dials.Load())
	}
}

func TestBoundedPipelineCreatorJoinsDialWithoutClosingPool(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var dials atomic.Int32
	pt := NewPipelineTransport(PipelineOpts{
		DialContext: func(ctx context.Context) (DnsConn, error) {
			dials.Add(1)
			close(started)
			<-release
			client, server := net.Pipe()
			go echoDNSPeer(server)
			return NewDnsConn(TraditionalDnsConnOpts{WithLengthHeader: true}, client), nil
		},
		MaxConcurrentQueryWhileDialing: 16,
	})
	defer pt.Close()
	ctx, cancel := context.WithCancel(query_context.WithBoundedWork(context.Background()))
	defer cancel()
	q := boundedQuery(t)
	errs := make(chan error, 1)
	go func() { _, err := pt.ExchangeContext(ctx, q); errs <- err }()
	waitBounded(t, started)
	cancel()
	var releaseOnce sync.Once
	finish := func() { releaseOnce.Do(func() { close(release) }) }
	defer finish()
	assertStillWorking(t, errs)
	finish()
	if err := waitBounded(t, errs); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	normalCtx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	r, err := pt.ExchangeContext(normalCtx, q)
	if err != nil {
		t.Fatal(err)
	}
	pool.ReleaseBuf(r)
	if dials.Load() != 1 {
		t.Fatalf("ordinary exchange should reuse the dialed connection: %d dials", dials.Load())
	}
}
