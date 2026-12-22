package upstream

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go/http3"
)

// The first (bounded) client is held at TLS handshake. A second ordinary
// request must complete on its own connection without waiting for that dial.
// Canceling the bounded request afterwards must not poison foreground reuse.
func TestDoHHTTP3BoundedHandshakeIsolation(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cert, err := utils.GenerateCertificate("test")
	if err != nil {
		t.Fatal(err)
	}
	firstStarted := make(chan struct{})
	release := make(chan struct{})
	var handshakeCount atomic.Int32
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			if handshakeCount.Add(1) == 1 {
				close(firstStarted)
				<-release
			}
			return nil, nil
		},
	}
	srv := &http3.Server{TLSConfig: tlsConfig, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		if err != nil {
			t.Error(err)
			return
		}
		q := new(dns.Msg)
		if err := q.Unpack(raw); err != nil {
			t.Error(err)
			return
		}
		b, err := new(dns.Msg).SetReply(q).Pack()
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(b)
	})}
	go func() { _ = srv.Serve(conn) }()
	defer srv.Close()
	defer close(release)
	u, err := NewUpstream("https://"+conn.LocalAddr().String()+"/dns-query", Opt{EnableHTTP3: true, TLSConfig: &tls.Config{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	q, err := new(dns.Msg).SetQuestion("learning.test.", dns.TypeA).Pack()
	if err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithCancel(query_context.WithBoundedWork(context.Background()))
	defer cancel()
	done := make(chan error, 1)
	go func() {
		r, err := u.ExchangeContext(bounded, q)
		if r != nil {
			pool.ReleaseBuf(r)
		}
		done <- err
	}()
	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("bounded handshake never started")
	}
	ordinaryQuery := func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		r, err := u.ExchangeContext(ctx, q)
		if err != nil {
			t.Fatal("ordinary query blocked or failed:", err)
		}
		pool.ReleaseBuf(r)
	}
	ordinaryQuery()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("bounded query succeeded unexpectedly")
		}
	case <-time.After(time.Second):
		t.Fatal("bounded query didn't cancel")
	}
	ordinaryQuery()
	if n := handshakeCount.Load(); n != 2 {
		t.Fatalf("expected two isolated connections with ordinary reuse, got %d handshakes", n)
	}
}
