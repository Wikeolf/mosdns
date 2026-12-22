package fakeip

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/domain"
	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/netlist"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	fastforward "github.com/IrineSistiana/mosdns/v5/plugin/executable/forward"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

const fixtureTimeout = 3 * time.Second

type testDomainProvider struct{ matcher *domain.FullMatcher[struct{}] }

func (p testDomainProvider) GetDomainMatcher() domain.Matcher[struct{}] { return p.matcher }

type testIPProvider struct{ matcher netlist.Matcher }

func (p testIPProvider) GetIPMatcher() netlist.Matcher { return p.matcher }

type fakeipFixture struct {
	plugin    *forwardFakeIP
	fakeCalls atomic.Int64
	realCalls atomic.Int64
	logs      *observer.ObservedLogs
}

func testDomains(t *testing.T, names ...string) testDomainProvider {
	t.Helper()
	m := domain.NewFullMatcher[struct{}]()
	for _, name := range names {
		if err := m.Add(name, struct{}{}); err != nil {
			t.Fatal(err)
		}
	}
	return testDomainProvider{m}
}

func fixture(t *testing.T, args Args, fake, real sequence.ExecutableFunc, staticReal, staticFake []string) *fakeipFixture {
	t.Helper()
	f := new(fakeipFixture)
	if fake == nil {
		fake = answerWith(60, "198.18.0.1", "fd00::1")
	}
	if real == nil {
		real = answerWith(60, "192.0.2.1", "2001:db8::1")
	}
	ip := netlist.NewList()
	ip.Append(netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32"))
	ip.Sort()
	args.FakeResolver = "fake"
	args.RealResolver = "real"
	args.DomainSet = "real-domains"
	args.FakeIPDomainSet = "fake-domains"
	args.IPMatcher = "cn-ips"
	m := coremain.NewTestMosdnsWithPlugins(map[string]any{
		"fake": sequence.ExecutableFunc(func(ctx context.Context, q *query_context.Context) error {
			f.fakeCalls.Add(1)
			return fake(ctx, q)
		}),
		"real": sequence.ExecutableFunc(func(ctx context.Context, q *query_context.Context) error {
			f.realCalls.Add(1)
			return real(ctx, q)
		}),
		"real-domains": testDomains(t, staticReal...),
		"fake-domains": testDomains(t, staticFake...),
		"cn-ips":       testIPProvider{ip},
	})
	p, err := newForwardFakeIPPlugin(coremain.NewBP("fixture", m), &args)
	if err != nil {
		t.Fatal(err)
	}
	f.plugin = p
	core, logs := observer.New(zap.InfoLevel)
	p.logger = zap.New(core)
	f.logs = logs
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Error(err)
		}
	})
	return f
}

func answerWith(ttl uint32, addresses ...string) sequence.ExecutableFunc {
	return func(_ context.Context, q *query_context.Context) error {
		r := new(dns.Msg)
		r.SetReply(q.Q())
		question := q.QQuestion()
		for _, s := range addresses {
			addr := netip.MustParseAddr(s)
			h := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: ttl}
			if addr.Is4() && question.Qtype == dns.TypeA {
				r.Answer = append(r.Answer, &dns.A{Hdr: h, A: net.IP(addr.AsSlice())})
			}
			if addr.Is6() && question.Qtype == dns.TypeAAAA {
				r.Answer = append(r.Answer, &dns.AAAA{Hdr: h, AAAA: net.IP(addr.AsSlice())})
			}
		}
		q.SetResponse(r)
		return nil
	}
}

func newQ(name string, qtype uint16) *query_context.Context {
	return query_context.NewContext(new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype))
}

func ask(t *testing.T, f *fakeipFixture, q *query_context.Context) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
	defer cancel()
	if err := f.plugin.Exec(ctx, q); err != nil {
		t.Fatal(err)
	}
	return firstAddress(t, q)
}

func firstAddress(t *testing.T, q *query_context.Context) string {
	t.Helper()
	if q.R() == nil {
		t.Fatal("missing response")
	}
	for _, rr := range q.R().Answer {
		switch a := rr.(type) {
		case *dns.A:
			return a.A.String()
		case *dns.AAAA:
			return a.AAAA.String()
		}
	}
	t.Fatalf("no address in answer: %v", q.R())
	return ""
}

func expectAddress(t *testing.T, f *fakeipFixture, q *query_context.Context, want string) {
	t.Helper()
	if got := ask(t, f, q); got != want {
		t.Fatalf("address got %q want %q", got, want)
	}
}

func until(t *testing.T, pred func() bool, what string) {
	t.Helper()
	timer := time.NewTimer(fixtureTimeout)
	defer timer.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !pred() {
		select {
		case <-timer.C:
			t.Fatalf("timeout waiting for %s", what)
		case <-tick.C:
		}
	}
}

func awaitCache(t *testing.T, f *fakeipFixture, wantReal, wantFake int) {
	t.Helper()
	until(t, func() bool { r, fake := f.plugin.cache.counts(); return r == wantReal && fake == wantFake }, "learned cache")
}

func awaitSignal(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(fixtureTimeout):
		t.Fatalf("timeout waiting for %s", label)
	}
}

func TestForwardFakeIPColdAndLearn(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	f := fixture(t, Args{}, func(ctx context.Context, q *query_context.Context) error {
		if query_context.IsBoundedWork(ctx) {
			t.Error("foreground FakeIP resolver incorrectly marked bounded")
		}
		return answerWith(60, "198.18.0.1")(ctx, q)
	}, func(ctx context.Context, q *query_context.Context) error {
		first := false
		once.Do(func() { first = true; close(entered) })
		if first {
			if !query_context.IsBoundedWork(ctx) {
				t.Error("learning resolver missing bounded context marker")
			}
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		} else if query_context.IsBoundedWork(ctx) {
			t.Error("direct learned RealIP foreground resolver incorrectly marked bounded")
		}
		return answerWith(60, "192.0.2.1", "192.0.2.2")(ctx, q)
	}, nil, nil)
	t.Cleanup(func() { closeIfOpen(release) })
	// The real lookup cannot finish until after the client's fake answer is returned.
	expectAddress(t, f, newQ("cold.test", dns.TypeA), "198.18.0.1")
	awaitSignal(t, entered, "real learning start")
	close(release)
	awaitCache(t, f, 1, 0)
	expectAddress(t, f, newQ("COLD.test", dns.TypeA), "192.0.2.1")
	if f.fakeCalls.Load() != 1 || f.realCalls.Load() != 2 {
		t.Fatalf("unexpected calls fake=%d real=%d", f.fakeCalls.Load(), f.realCalls.Load())
	}
}

func closeIfOpen(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func TestForwardFakeIPMixedAndTypeIsolation(t *testing.T) {
	f := fixture(t, Args{}, nil, answerWith(60, "192.0.2.1", "203.0.113.1", "2001:db8::1"), nil, nil)
	expectAddress(t, f, newQ("mixed.test", dns.TypeA), "198.18.0.1")
	awaitCache(t, f, 0, 1)
	expectAddress(t, f, newQ("mixed.test", dns.TypeA), "198.18.0.1")
	if f.realCalls.Load() != 1 {
		t.Fatal("mixed address classification was not reused")
	}
	expectAddress(t, f, newQ("mixed.test", dns.TypeAAAA), "fd00::1")
	awaitCache(t, f, 1, 1)
	expectAddress(t, f, newQ("mixed.test", dns.TypeAAAA), "2001:db8::1")
}

func TestForwardFakeIPStaticPriority(t *testing.T) {
	f := fixture(t, Args{}, nil, nil, []string{"both.test", "real.test"}, []string{"both.test", "fake.test"})
	expectAddress(t, f, newQ("both.test", dns.TypeA), "192.0.2.1")
	expectAddress(t, f, newQ("real.test", dns.TypeA), "192.0.2.1")
	expectAddress(t, f, newQ("fake.test", dns.TypeA), "198.18.0.1")
	if f.realCalls.Load() != 2 || f.fakeCalls.Load() != 1 || f.plugin.cache.len() != 0 {
		t.Fatal("static domain paths unexpectedly learned or queried another upstream")
	}
}

func TestForwardFakeIPFakeFailureFallback(t *testing.T) {
	for _, name := range []string{"error", "nil", "servfail"} {
		t.Run(name, func(t *testing.T) {
			fake := sequence.ExecutableFunc(func(_ context.Context, q *query_context.Context) error {
				switch name {
				case "error":
					return errors.New("fake upstream failed")
				case "servfail":
					r := new(dns.Msg).SetRcode(q.Q(), dns.RcodeServerFailure)
					q.SetResponse(r)
				}
				return nil
			})
			f := fixture(t, Args{}, fake, nil, nil, nil)
			expectAddress(t, f, newQ("fallback.test", dns.TypeA), "192.0.2.1")
		})
	}
}

func TestForwardFakeIPConcurrentBound(t *testing.T) {
	started := make(chan struct{}, 100)
	release := make(chan struct{})
	f := fixture(t, Args{MaxConcurrentLearns: 1, MaxEntries: 2}, nil, func(ctx context.Context, q *query_context.Context) error {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		return answerWith(60, "192.0.2.1")(ctx, q)
	}, nil, nil)
	t.Cleanup(func() { closeIfOpen(release) })
	expectAddress(t, f, newQ("blocked.test", dns.TypeA), "198.18.0.1")
	awaitSignal(t, started, "first learner")
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		for _, name := range []string{"blocked.test", fmt.Sprintf("overflow-%d.test", i)} {
			wg.Add(1)
			go func(name string) {
				defer wg.Done()
				q := newQ(name, dns.TypeA)
				ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
				defer cancel()
				if err := f.plugin.Exec(ctx, q); err != nil || q.R() == nil {
					t.Errorf("overload query %s failed: %v", name, err)
				}
			}(name)
		}
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	awaitSignal(t, done, "all fake answers while real lookup blocked")
	if got := f.realCalls.Load(); got != 1 {
		t.Fatalf("singleflight or concurrency cap violated: real calls=%d", got)
	}
	close(release)
	awaitCache(t, f, 1, 0)
	if got := f.realCalls.Load(); got != 1 {
		t.Fatalf("unexpected deferred learns after overflow: %d", got)
	}
}

func TestForwardFakeIPTTL(t *testing.T) {
	f := fixture(t, Args{MaxLearnTTL: 10}, nil, answerWith(1, "192.0.2.1"), nil, nil)
	base := time.Now()
	var ns atomic.Int64
	// Inject a deterministic clock into the cache before any learning.
	f.plugin.cache.now = func() time.Time { return base.Add(time.Duration(ns.Load())) }
	expectAddress(t, f, newQ("ttl.test", dns.TypeA), "198.18.0.1")
	awaitCache(t, f, 1, 0)
	ns.Store(int64(999 * time.Millisecond))
	expectAddress(t, f, newQ("ttl.test", dns.TypeA), "192.0.2.1")
	ns.Store(int64(time.Second))
	expectAddress(t, f, newQ("ttl.test", dns.TypeA), "198.18.0.1")
}

func awaitIdle(t *testing.T, f *fakeipFixture) {
	t.Helper()
	until(t, func() bool {
		f.plugin.mu.Lock()
		defer f.plugin.mu.Unlock()
		return len(f.plugin.flights) == 0
	}, "no pending learn")
}

func TestForwardFakeIPInvalidResponsesDoNotLearn(t *testing.T) {
	for _, kind := range []string{"nxdomain", "nodata", "servfail", "ttl-zero", "error", "truncated"} {
		t.Run(kind, func(t *testing.T) {
			f := fixture(t, Args{}, nil, func(ctx context.Context, q *query_context.Context) error {
				if kind == "error" {
					return errors.New("upstream unavailable")
				}
				ttl := uint32(60)
				if kind == "ttl-zero" {
					ttl = 0
				}
				if err := answerWith(ttl, "192.0.2.1")(ctx, q); err != nil {
					return err
				}
				switch kind {
				case "nxdomain":
					q.R().Rcode = dns.RcodeNameError
				case "nodata":
					q.R().Answer = nil
				case "servfail":
					q.R().Rcode = dns.RcodeServerFailure
				case "truncated":
					q.R().Truncated = true
				}
				return nil
			}, nil, nil)
			for i := int64(1); i <= 2; i++ {
				expectAddress(t, f, newQ("invalid.test", dns.TypeA), "198.18.0.1")
				until(t, func() bool { return f.realCalls.Load() == i }, "real attempt")
				awaitIdle(t, f)
				if f.plugin.cache.len() != 0 {
					t.Fatal("invalid response learned")
				}
			}
		})
	}
}

func TestForwardFakeIPEDNSIsolation(t *testing.T) {
	ecs := func() dns.EDNS0 {
		return &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(203, 0, 113, 0)}
	}
	cookie := func() dns.EDNS0 {
		return &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "1234567890abcdef"}
	}
	padding := func() dns.EDNS0 {
		return &dns.EDNS0_PADDING{Padding: make([]byte, 16)}
	}
	for _, tc := range []struct {
		kind   string
		option func() dns.EDNS0
		real   bool
	}{
		{kind: "client-ecs", option: ecs},
		{kind: "upstream-ecs", option: ecs},
		{kind: "client-cookie", option: cookie},
		{kind: "upstream-cookie", option: cookie},
		{kind: "client-padding", option: padding},
		{kind: "upstream-padding", option: padding},
		{kind: "client-do", real: true},
		{kind: "upstream-do", real: true},
		{kind: "cd", real: true},
		{kind: "ad", real: true},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			f := fixture(t, Args{}, nil, nil, nil, nil)
			name := tc.kind + ".test"
			unsafeQuery := func() *query_context.Context {
				m := new(dns.Msg).SetQuestion(name+".", dns.TypeA)
				switch tc.kind {
				case "client-ecs", "client-cookie", "client-padding":
					m.SetEdns0(1232, false)
					m.IsEdns0().Option = append(m.IsEdns0().Option, tc.option())
				case "client-do":
					m.SetEdns0(1232, true)
				case "cd":
					m.CheckingDisabled = true
				case "ad":
					m.AuthenticatedData = true
				}
				q := query_context.NewContext(m)
				switch tc.kind {
				case "upstream-ecs", "upstream-cookie", "upstream-padding":
					q.QOpt().Option = append(q.QOpt().Option, tc.option())
				case "upstream-do":
					q.QOpt().SetDo()
				}
				return q
			}
			assertUnsafe := func() {
				before := f.plugin.cache.len()
				beforeReal, beforeFake := f.realCalls.Load(), f.fakeCalls.Load()
				want := "198.18.0.1"
				if tc.real {
					want = "192.0.2.1"
				}
				expectAddress(t, f, unsafeQuery(), want)
				awaitIdle(t, f)
				if f.plugin.cache.len() != before {
					t.Fatal("unsafe EDNS query wrote cache")
				}
				dReal, dFake := f.realCalls.Load()-beforeReal, f.fakeCalls.Load()-beforeFake
				if tc.real && (dReal != 1 || dFake != 0) || !tc.real && (dReal != 0 || dFake != 1) {
					t.Fatalf("unsafe query ran wrong upstream(s): real=%d fake=%d", dReal, dFake)
				}
			}
			// A cold unsafe query must neither populate the cache nor create a learner.
			assertUnsafe()
			expectAddress(t, f, newQ(name, dns.TypeA), "198.18.0.1")
			awaitCache(t, f, 1, 0)
			awaitIdle(t, f)
			// The same unsafe query with a learned Real classification present must
			// still use its own policy instead of the learned route.
			assertUnsafe()
			expectAddress(t, f, newQ(name, dns.TypeA), "192.0.2.1")
		})
	}
}

func TestForwardFakeIPClientCancellationAndCopy(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	f := fixture(t, Args{}, nil, func(ctx context.Context, q *query_context.Context) error {
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		// If fake response context aliased this value, altering it after return
		// races with the detached real lookup or changes its cache key.
		if q.QQuestion().Name != "snapshot.test." {
			return errors.New("query was aliased")
		}
		return answerWith(60, "192.0.2.1")(ctx, q)
	}, nil, nil)
	t.Cleanup(func() { closeIfOpen(release) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q := newQ("snapshot.test", dns.TypeA)
	if err := f.plugin.Exec(ctx, q); err != nil {
		t.Fatal(err)
	}
	cancel()
	awaitSignal(t, started, "detached lookup")
	q.Q().Question[0].Name = "changed.test."
	close(release)
	awaitCache(t, f, 1, 0)
	if firstAddress(t, q) != "198.18.0.1" {
		t.Fatal("real lookup replaced fake reply")
	}
}

func TestForwardFakeIPCloseCancelsLearners(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})
	f := fixture(t, Args{}, nil, func(ctx context.Context, q *query_context.Context) error {
		close(started)
		<-ctx.Done()
		close(cancelled)
		return ctx.Err()
	}, nil, nil)
	expectAddress(t, f, newQ("close.test", dns.TypeA), "198.18.0.1")
	awaitSignal(t, started, "learn start")
	closed := make(chan struct{})
	go func() {
		if err := f.plugin.Close(); err != nil {
			t.Error(err)
		}
		close(closed)
	}()
	awaitSignal(t, cancelled, "learner context cancellation")
	awaitSignal(t, closed, "close completion")
	awaitIdle(t, f)
}

func TestForwardFakeIPHighCardinalityNoLogGrowth(t *testing.T) {
	f := fixture(t, Args{MaxEntries: 8}, nil, nil, nil, nil)
	for i := 0; i < 64; i++ {
		expectAddress(t, f, newQ(fmt.Sprintf("name-%d.test", i), dns.TypeA), "198.18.0.1")
		awaitIdle(t, f)
	}
	if n := f.plugin.cache.len(); n != 8 {
		t.Fatalf("bounded cache size=%d, want 8", n)
	}
	if n := f.logs.Len(); n > 4 {
		t.Fatalf("unbounded per-domain logging: %d info+ logs for 64 misses", n)
	}
}

func TestForwardFakeIPTTLMaxAndCNAME(t *testing.T) {
	for _, tc := range []struct {
		name          string
		ttl, cnameTTL uint32
		max           int
		expires       time.Duration
	}{
		{"clamp", 100, 100, 2, 2 * time.Second},
		{"min-cname", 100, 1, 10, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixture(t, Args{MaxLearnTTL: tc.max}, nil, func(ctx context.Context, q *query_context.Context) error {
				if err := answerWith(tc.ttl, "192.0.2.1")(ctx, q); err != nil {
					return err
				}
				a := q.R().Answer[0].(*dns.A)
				a.Hdr.Name = "destination.test."
				cname := &dns.CNAME{Hdr: dns.RR_Header{Name: q.QQuestion().Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: tc.cnameTTL}, Target: a.Hdr.Name}
				q.R().Answer = append([]dns.RR{cname}, q.R().Answer...)
				return nil
			}, nil, nil)
			base := time.Now()
			var ns atomic.Int64
			f.plugin.cache.now = func() time.Time { return base.Add(time.Duration(ns.Load())) }
			expectAddress(t, f, newQ("ttl-cname.test", dns.TypeA), "198.18.0.1")
			awaitCache(t, f, 1, 0)
			awaitIdle(t, f)
			ns.Store(int64(tc.expires - time.Nanosecond))
			expectAddress(t, f, newQ("ttl-cname.test", dns.TypeA), "192.0.2.1")
			ns.Store(int64(tc.expires))
			expectAddress(t, f, newQ("ttl-cname.test", dns.TypeA), "198.18.0.1")
		})
	}
}

func TestForwardFakeIPServerMetadataIsolation(t *testing.T) {
	f := fixture(t, Args{}, nil, nil, nil, nil)
	metaQ := func(ip string) *query_context.Context {
		q := newQ("meta.test", dns.TypeA)
		q.ServerMeta.ClientAddr = netip.MustParseAddr(ip)
		return q
	}
	expectAddress(t, f, metaQ("192.0.2.111"), "198.18.0.1")
	awaitCache(t, f, 1, 0)
	expectAddress(t, f, metaQ("192.0.2.111"), "192.0.2.1")
	expectAddress(t, f, metaQ("192.0.2.112"), "198.18.0.1")
	awaitCache(t, f, 2, 0)
}

func TestForwardFakeIPCoalescedFallbackCopies(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	f := fixture(t, Args{}, func(_ context.Context, q *query_context.Context) error { return errors.New("fake unavailable") }, func(ctx context.Context, q *query_context.Context) error {
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		return answerWith(60, "192.0.2.1")(ctx, q)
	}, nil, nil)
	t.Cleanup(func() { closeIfOpen(release) })
	qa, qb := newQ("copy.test", dns.TypeA), newQ("COPY.test", dns.TypeA)
	qa.Q().Id = 111
	qb.Q().Id = 222
	errs := make(chan error, 2)
	for _, q := range []*query_context.Context{qa, qb} {
		go func(q *query_context.Context) {
			ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
			defer cancel()
			errs <- f.plugin.Exec(ctx, q)
		}(q)
	}
	awaitSignal(t, started, "shared real lookup")
	until(t, func() bool { return f.fakeCalls.Load() == 2 }, "both fake attempts")
	close(release)
	for i := 0; i < 2; i++ {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(fixtureTimeout):
			t.Fatal("fallback timeout")
		}
	}
	if qa.R().Id != 111 || qb.R().Id != 222 || qa.R().Question[0].Name != "copy.test." || qb.R().Question[0].Name != "COPY.test." {
		t.Fatalf("wrong response ID or question: %v / %v", qa.R(), qb.R())
	}
	if qa.RespOpt() != nil || qb.RespOpt() != nil {
		t.Fatal("non-EDNS clients gained a response OPT")
	}
	qa.R().Answer[0].(*dns.A).A[0] = 0
	if got := firstAddress(t, qb); got != "192.0.2.1" {
		t.Fatalf("fallback responses aliased: %s", got)
	}
	if f.realCalls.Load() != 1 {
		t.Fatalf("real calls=%d, want 1", f.realCalls.Load())
	}
}

func TestForwardFakeIPCancelledFallback(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	f := fixture(t, Args{}, func(context.Context, *query_context.Context) error { return errors.New("fake unavailable") }, func(ctx context.Context, q *query_context.Context) error {
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		return answerWith(60, "192.0.2.1")(ctx, q)
	}, nil, nil)
	t.Cleanup(func() { closeIfOpen(release) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errs := make(chan error, 1)
	go func() { errs <- f.plugin.Exec(ctx, newQ("cancel-fallback.test", dns.TypeA)) }()
	awaitSignal(t, started, "real lookup")
	cancel()
	select {
	case err := <-errs:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want cancelled", err)
		}
	case <-time.After(fixtureTimeout):
		t.Fatal("cancelled client wait blocked")
	}
	close(release)
	awaitCache(t, f, 1, 0)
}

func TestForwardFakeIPPrivateContextIsolation(t *testing.T) {
	f := fixture(t, Args{}, nil, nil, nil, nil)
	key := query_context.RegKey()
	for i, kind := range []string{"mark", "value"} {
		name := kind + ".test"
		assertPrivate := func() {
			q := newQ(name, dns.TypeA)
			if kind == "mark" {
				q.SetMark(42)
			} else {
				q.StoreValue(key, []byte{1, 2, 3})
			}
			before := f.plugin.cache.len()
			beforeReal := f.realCalls.Load()
			expectAddress(t, f, q, "198.18.0.1")
			awaitIdle(t, f)
			if n := f.plugin.cache.len(); n != before {
				t.Fatalf("private context was learned: %d != %d", n, before)
			}
			if n := f.realCalls.Load(); n != beforeReal {
				t.Fatalf("private context was sent to RealIP: %d != %d", n, beforeReal)
			}
		}
		assertPrivate()
		expectAddress(t, f, newQ(name, dns.TypeA), "198.18.0.1")
		awaitCache(t, f, i+1, 0)
		awaitIdle(t, f)
		assertPrivate()
		expectAddress(t, f, newQ(name, dns.TypeA), "192.0.2.1")
	}
}

// testDNSAddress starts a local UDP/TCP DNS server and waits for notification
// from dns.Server, so timing is not dependent on arbitrary startup sleeps.
func testDNSAddress(t *testing.T, protocol string, handler dns.Handler) string {
	t.Helper()
	ready := make(chan struct{})
	stopped := make(chan error, 1)
	s := &dns.Server{Net: protocol, Handler: handler, NotifyStartedFunc: func() { close(ready) }}
	var addr string
	if protocol == "tcp" {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s.Listener = l
		addr = l.Addr().String()
	} else {
		p, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s.PacketConn = p
		addr = p.LocalAddr().String()
	}
	go func() { stopped <- s.ActivateAndServe() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
		defer cancel()
		if err := s.ShutdownContext(ctx); err != nil {
			t.Error(err)
		}
		select {
		case err := <-stopped:
			if err != nil {
				t.Error(err)
			}
		case <-ctx.Done():
			t.Error("DNS server did not stop")
		}
	})
	awaitSignal(t, ready, "local DNS server ready")
	return protocol + "://" + addr
}

func TestForwardFakeIPBoundedActualForward(t *testing.T) {
	for _, protocol := range []string{"udp", "tcp"} {
		t.Run(protocol, func(t *testing.T) {
			// The fast server waits for the silent upstream to actually receive
			// this request. This prevents the test from passing merely because a
			// fast reply won the race before the slow upstream started.
			slowQueries := make(chan string, 32)
			slow := testDNSAddress(t, protocol, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
				select {
				case slowQueries <- r.Question[0].Name:
				default:
					t.Error("unexpected unbounded slow queries")
				}
			}))
			fast := testDNSAddress(t, protocol, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
				select {
				case name := <-slowQueries:
					if name != r.Question[0].Name {
						t.Errorf("slow upstream stale query %s, want %s", name, r.Question[0].Name)
					}
				case <-time.After(fixtureTimeout):
					t.Error("slow upstream did not receive request")
					return
				}
				reply := new(dns.Msg).SetReply(r)
				reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}}
				if err := w.WriteMsg(reply); err != nil {
					t.Error(err)
				}
			}))
			fw, err := fastforward.NewForward(&fastforward.Args{
				Concurrent: 2,
				Upstreams:  []fastforward.UpstreamConfig{{Tag: "fast", Addr: fast}, {Tag: "slow", Addr: slow}},
			}, fastforward.Opts{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := fw.Close(); err != nil {
					t.Error(err)
				}
			})
			reg := prometheus.NewRegistry()
			if err := fw.RegisterMetricsTo(reg); err != nil {
				t.Fatal(err)
			}
			f := fixture(t, Args{MaxConcurrentLearns: 1}, nil, fw.Exec, nil, nil)
			for i := 0; i < 8; i++ {
				expectAddress(t, f, newQ(fmt.Sprintf("bounded-%d.test", i), dns.TypeA), "198.18.0.1")
				awaitCache(t, f, i+1, 0)
				awaitIdle(t, f)
				families, err := reg.Gather()
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, family := range families {
					if family.GetName() != "thread" {
						continue
					}
					found = true
					for _, m := range family.GetMetric() {
						if n := m.GetGauge().GetValue(); n != 0 {
							t.Fatalf("forward worker still active outside FakeIP admission slot: %g (%v)", n, m.GetLabel())
						}
					}
				}
				if !found {
					t.Fatal("missing upstream thread metric")
				}
			}
		})
	}
}

func TestForwardFakeIPCoalescedFallbackEDNS(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	f := fixture(t, Args{}, func(_ context.Context, q *query_context.Context) error {
		q.RespOpt().SetUDPSize(548)
		q.RespOpt().SetZ(0x04)
		q.RespOpt().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: 23, ExtraText: "bogus fake failure"}}
		return errors.New("fake failed")
	}, func(ctx context.Context, q *query_context.Context) error {
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		if err := answerWith(60, "192.0.2.1")(ctx, q); err != nil {
			return err
		}
		q.RespOpt().SetUDPSize(1400)
		q.RespOpt().SetZ(0x20)
		q.RespOpt().SetDo()
		q.RespOpt().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: 3, ExtraText: "real stale answer"}}
		// Upstream EDNS is independent of the response we send to the client.
		r := q.R()
		r.SetEdns0(1232, false)
		r.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: 3, ExtraText: "upstream stale answer"}}
		q.SetResponse(r)
		return nil
	}, nil, nil)
	t.Cleanup(func() { closeIfOpen(release) })
	mk := func(name string, id uint16) *query_context.Context {
		m := new(dns.Msg).SetQuestion(name+".", dns.TypeA)
		m.Id = id
		m.SetEdns0(1400, false)
		return query_context.NewContext(m)
	}
	qa, qb := mk("edns-copy.test", 111), mk("EDNS-COPY.test", 222)
	errs := make(chan error, 2)
	for _, q := range []*query_context.Context{qa, qb} {
		go func(q *query_context.Context) {
			ctx, cancel := context.WithTimeout(context.Background(), fixtureTimeout)
			defer cancel()
			errs <- f.plugin.Exec(ctx, q)
		}(q)
	}
	awaitSignal(t, started, "shared EDNS RealIP")
	until(t, func() bool { return f.fakeCalls.Load() == 2 }, "two fake attempts")
	close(release)
	for i := 0; i < 2; i++ {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(fixtureTimeout):
			t.Fatal("EDNS fallback timeout")
		}
	}
	check := func(q *query_context.Context, id uint16, name string) {
		t.Helper()
		if q.R().Id != id || q.R().Question[0].Name != name+"." {
			t.Fatalf("wrong fallback identity: %v", q.R())
		}
		opt := q.RespOpt()
		if opt == nil || opt.UDPSize() != 1400 || opt.Z() != 0x20 || !opt.Do() || len(opt.Option) != 1 {
			t.Fatalf("client response OPT not replaced with RealIP snapshot: %v", opt)
		}
		ede, ok := opt.Option[0].(*dns.EDNS0_EDE)
		if !ok || ede.InfoCode != 3 || ede.ExtraText != "real stale answer" {
			t.Fatalf("wrong EDE: %v", opt.Option)
		}
		up := q.UpstreamOpt()
		if up == nil || len(up.Option) != 1 || up.Option[0].(*dns.EDNS0_EDE).ExtraText != "upstream stale answer" {
			t.Fatalf("upstream OPT not preserved separately: %v", up)
		}
	}
	check(qa, 111, "edns-copy.test")
	check(qb, 222, "EDNS-COPY.test")
	qa.RespOpt().Option[0].(*dns.EDNS0_EDE).ExtraText = "mutated"
	qa.RespOpt().SetUDPSize(512)
	qa.UpstreamOpt().Option[0].(*dns.EDNS0_EDE).ExtraText = "mutated"
	check(qb, 222, "EDNS-COPY.test")
	if f.realCalls.Load() != 1 {
		t.Fatalf("real calls=%d want 1", f.realCalls.Load())
	}
}
