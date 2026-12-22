package fastforward

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
	"github.com/prometheus/client_model/go"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestBoundedForwardCancelsAndJoinsDoH(t *testing.T) {
	slowStarted := make(chan struct{})
	slowCanceled := make(chan struct{})
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		close(slowStarted)
		select {
		case <-req.Context().Done():
			close(slowCanceled)
		case <-time.After(10 * time.Second):
			t.Error("slow DoH request was not canceled")
		}
	}))
	defer slow.Close()
	fast := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		select {
		case <-slowStarted:
		case <-req.Context().Done():
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(req.URL.Query().Get("dns"))
		if err != nil {
			t.Error(err)
			return
		}
		q := new(dns.Msg)
		if err := q.Unpack(raw); err != nil {
			t.Error(err)
			return
		}
		r := new(dns.Msg).SetReply(q)
		r.Answer = append(r.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   []byte{192, 0, 2, 1},
		})
		p, err := r.Pack()
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(p)
	}))
	defer fast.Close()

	core, logs := observer.New(zap.WarnLevel)
	f, err := NewForward(&Args{Concurrent: 2, Upstreams: []UpstreamConfig{
		{Addr: fast.URL, InsecureSkipVerify: true},
		{Addr: slow.URL, InsecureSkipVerify: true},
	}}, Opts{Logger: zap.New(core)})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	ctx, cancel := context.WithTimeout(query_context.WithBoundedWork(context.Background()), 2*time.Second)
	defer cancel()
	q := new(dns.Msg).SetQuestion("learning.test.", dns.TypeA)
	r, err := f.exchange(ctx, query_context.NewContext(q), f.us)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Answer) != 1 || r.Id != q.Id {
		t.Fatalf("bad response: %v", r)
	}
	for i, u := range f.us {
		var metric io_prometheus_client.Metric
		if err := u.thread.Write(&metric); err != nil {
			t.Fatal(err)
		}
		if val := metric.GetGauge().GetValue(); val != 0 {
			t.Errorf("worker %d still running: %v", i, val)
		}
	}
	select {
	case <-slowCanceled:
	case <-time.After(time.Second):
		t.Fatal("slow HTTP request still active after successful forward")
	}
	if logs.Len() != 0 {
		t.Fatalf("unexpected warning logs: %v", logs.All())
	}
}

// With an actual TCP listener that intentionally stalls before TLS handshake,
// request cancellation must abort the socket, rather than retaining a
// background TLS handshake until the normal 3s timeout expires.
func TestBoundedForwardCancelsPendingTLSHandshake(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan struct{})
	closed := make(chan struct{})
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		close(accepted)
		_, _ = io.Copy(io.Discard, c)
		close(closed)
	}()
	f, err := NewForward(&Args{Upstreams: []UpstreamConfig{{Addr: "https://" + l.Addr().String() + "/dns-query", InsecureSkipVerify: true}}}, Opts{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ctx, cancel := context.WithCancel(query_context.WithBoundedWork(context.Background()))
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := f.exchange(ctx, query_context.NewContext(new(dns.Msg).SetQuestion("learning.test.", dns.TypeA)), f.us)
		result <- err
	}()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("no TCP connection")
	}
	cancel()
	select {
	case <-result:
	case <-time.After(time.Second):
		t.Fatal("forward did not promptly return")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("stalled TLS connection still open")
	}
}

func TestBoundedForwardHTTP2ReusesConnection(t *testing.T) {
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.ProtoMajor != 2 {
			t.Errorf("expected HTTP2, got %s", req.Proto)
		}
		raw, err := base64.RawURLEncoding.DecodeString(req.URL.Query().Get("dns"))
		if err != nil {
			t.Error(err)
			return
		}
		q := new(dns.Msg)
		if err := q.Unpack(raw); err != nil {
			t.Error(err)
			return
		}
		p, err := new(dns.Msg).SetReply(q).Pack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = w.Write(p)
	}))
	srv.EnableHTTP2 = true
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	f, err := NewForward(&Args{Upstreams: []UpstreamConfig{{Addr: srv.URL, InsecureSkipVerify: true}}}, Opts{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(query_context.WithBoundedWork(context.Background()), time.Second)
		_, err := f.exchange(ctx, query_context.NewContext(new(dns.Msg).SetQuestion("learning.test.", dns.TypeA)), f.us)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("expected reuse of one healthy HTTP2 connection, got %d", n)
	}
	// Foreground still uses the independent original HTTP2 pool.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = f.exchange(ctx, query_context.NewContext(new(dns.Msg).SetQuestion("ordinary.test.", dns.TypeA)), f.us)
	if err != nil {
		t.Fatal(err)
	}
	if n := conns.Load(); n != 2 {
		t.Fatalf("expected separate ordinary and bounded connections, got %d", n)
	}
}
