package cache

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
)

func TestBoundedCacheRefreshesExpiredEntrySynchronously(t *testing.T) {
	c := NewCache(&Args{LazyCacheTTL: 100}, Opts{})
	defer c.Close()
	q := query_context.NewContext(new(dns.Msg).SetQuestion("example.", dns.TypeA))
	keyStr := getMsgKey(q.Q())
	now := time.Now()
	stale := new(dns.Msg).SetReply(q.Q())
	stale.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(1, 2, 3, 4)}}
	c.backend.Store(key(keyStr), &item{resp: stale, storedTime: now.Add(-100 * time.Second), expirationTime: now.Add(-40 * time.Second)}, now.Add(time.Minute))
	count := 0
	next := sequence.ExecutableFunc(func(ctx context.Context, q *query_context.Context) error {
		count++
		if !query_context.IsBoundedWork(ctx) {
			t.Error("lost marker")
		}
		if q.R() != nil {
			t.Error("served expired response")
		}
		fresh := stale.Copy()
		fresh.Answer[0].(*dns.A).A = net.IPv4(5, 6, 7, 8)
		q.SetResponse(fresh)
		return nil
	})
	cw := sequence.NewChainWalker([]*sequence.ChainNode{{E: next}}, nil)
	ctx := query_context.WithBoundedWork(context.Background())
	if err := c.Exec(ctx, q, cw); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("refresh count = %d", count)
	}
	cached, lazy := getRespFromCache(keyStr, c.backend, true, expiredMsgTtl)
	if cached == nil || lazy || !cached.Answer[0].(*dns.A).A.Equal(net.IPv4(5, 6, 7, 8)) {
		t.Fatalf("refresh did not store fresh answer: %v lazy=%v", cached, lazy)
	}
	if ttl := cached.Answer[0].Header().Ttl; ttl < 59 || ttl > 60 {
		t.Fatalf("fresh TTL=%d", ttl)
	}
}
