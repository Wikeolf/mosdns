/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package fakeip

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/netlist"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
)

const PluginType = "forward_fakeip"

const (
	defaultMaxEntries          = 4096
	defaultMaxConcurrentLearns = 4
	defaultLearnTimeout        = 5           // seconds
	defaultMaxLearnTTL         = 6 * 60 * 60 // seconds
)

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() any { return new(Args) })
}

type Args struct {
	FakeResolver        string `yaml:"fake_resolver"`     // FakeIP resolver
	RealResolver        string `yaml:"real_resolver"`     // RealIP resolver
	DomainSet           string `yaml:"domain_set"`        // 已知域名集合，如果域名在此集合中，将直接使用RealIP解析
	FakeIPDomainSet     string `yaml:"fakeip_domain_set"` // FakeIP域名集合，如果域名在此集合中，将直接使用FakeIP解析
	IPMatcher           string `yaml:"ip_matcher"`        // IP匹配器，用于检查RealIP是否在特定IP集合中
	MaxEntries          int    `yaml:"max_entries"`
	MaxConcurrentLearns int    `yaml:"max_concurrent_learns"`
	LearnTimeout        int    `yaml:"learn_timeout"` // seconds
	MaxLearnTTL         int    `yaml:"max_learn_ttl"` // seconds
}

type forwardFakeIP struct {
	logger              *zap.Logger
	fakeResolver        sequence.Executable
	realResolver        sequence.Executable
	domainSet           data_provider.DomainMatcherProvider
	fakeIPDomainSet     data_provider.DomainMatcherProvider
	ipMatcher           netlist.Matcher
	cache               *classificationCache
	maxConcurrentLearns int
	learnTimeout        time.Duration
	maxLearnTTL         time.Duration

	// Protect admission, shutdown and publication of in-flight work.
	mu       sync.Mutex
	flights  map[string]*learnFlight
	closed   bool
	learnCtx context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	// Metrics
	queryTotal                   prometheus.Counter
	directRealResolveTotal       prometheus.Counter
	directFakeResolveTotal       prometheus.Counter
	dualResolveTotal             prometheus.Counter
	realResolverMatchedTotal     prometheus.Counter
	domainLearnTotal             prometheus.Counter
	domainLearnFailedTotal       prometheus.Counter
	fakeipDomainLearnTotal       prometheus.Counter
	fakeipDomainLearnFailedTotal prometheus.Counter
	domainSetSize                prometheus.GaugeFunc
	fakeIPDomainSetSize          prometheus.GaugeFunc
	cacheHitTotal                prometheus.Counter
	learnDroppedTotal            prometheus.Counter
	learnSkippedTotal            prometheus.Counter
	learnCoalescedTotal          prometheus.Counter
	learnInflight                prometheus.GaugeFunc
	cacheEvictionTotal           prometheus.CounterFunc
}

// learnFlight publishes an immutable response to waiters before closing done.
type learnFlight struct {
	done    chan struct{}
	ctx     context.Context
	resp    *dns.Msg
	respOpt *dns.OPT
}

func Init(bp *coremain.BP, args any) (any, error) {
	return newForwardFakeIPPlugin(bp, args.(*Args))
}

func newForwardFakeIPPlugin(bp *coremain.BP, args *Args) (*forwardFakeIP, error) {
	if len(args.FakeResolver) == 0 || len(args.RealResolver) == 0 {
		return nil, errors.New("args missing fake_resolver or real_resolver")
	}

	maxEntries, err := positiveOrDefault(args.MaxEntries, defaultMaxEntries)
	if err != nil {
		return nil, fmt.Errorf("max_entries: %w", err)
	}
	maxLearns, err := positiveOrDefault(args.MaxConcurrentLearns, defaultMaxConcurrentLearns)
	if err != nil {
		return nil, fmt.Errorf("max_concurrent_learns: %w", err)
	}
	learnTimeout, err := durationSeconds(args.LearnTimeout, defaultLearnTimeout)
	if err != nil {
		return nil, fmt.Errorf("learn_timeout: %w", err)
	}
	maxLearnTTL, err := durationSeconds(args.MaxLearnTTL, defaultMaxLearnTTL)
	if err != nil {
		return nil, fmt.Errorf("max_learn_ttl: %w", err)
	}

	// 获取FakeIP解析器
	fr := sequence.ToExecutable(bp.M().GetPlugin(args.FakeResolver))
	if fr == nil {
		return nil, fmt.Errorf("can not find fake resolver executable %s", args.FakeResolver)
	}

	// 获取RealIP解析器
	rr := sequence.ToExecutable(bp.M().GetPlugin(args.RealResolver))
	if rr == nil {
		return nil, fmt.Errorf("can not find real resolver executable %s", args.RealResolver)
	}

	var ds data_provider.DomainMatcherProvider
	if len(args.DomainSet) > 0 {
		provider, _ := bp.M().GetPlugin(args.DomainSet).(data_provider.DomainMatcherProvider)
		if provider == nil {
			return nil, fmt.Errorf("%s is not a DomainMatcherProvider", args.DomainSet)
		}
		ds = provider
	} else {
		return nil, errors.New("domain_set is required")
	}

	// 获取FakeIPDomainSet
	var fakeIPDS data_provider.DomainMatcherProvider
	if len(args.FakeIPDomainSet) > 0 {
		provider, _ := bp.M().GetPlugin(args.FakeIPDomainSet).(data_provider.DomainMatcherProvider)
		if provider == nil {
			return nil, fmt.Errorf("%s is not a DomainMatcherProvider", args.FakeIPDomainSet)
		}
		fakeIPDS = provider
	} else {
		return nil, errors.New("fakeip_domain_set is required")
	}

	var ipm netlist.Matcher
	if len(args.IPMatcher) > 0 {
		provider, _ := bp.M().GetPlugin(args.IPMatcher).(data_provider.IPMatcherProvider)
		if provider == nil {
			return nil, fmt.Errorf("%s is not a IPMatcherProvider", args.IPMatcher)
		}
		ipm = provider.GetIPMatcher()
	} else {
		return nil, errors.New("ip_matcher is required")
	}

	// 准备labels
	lb := map[string]string{"tag": bp.Tag()}

	s := &forwardFakeIP{
		logger:              bp.L(),
		fakeResolver:        fr,
		realResolver:        rr,
		domainSet:           ds,
		fakeIPDomainSet:     fakeIPDS,
		ipMatcher:           ipm,
		cache:               newClassificationCache(maxEntries, time.Now),
		maxConcurrentLearns: maxLearns,
		learnTimeout:        learnTimeout,
		maxLearnTTL:         maxLearnTTL,
		flights:             make(map[string]*learnFlight),

		// 初始化指标
		queryTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "query_total",
			Help:        "The total number of processed queries",
			ConstLabels: lb,
		}),
		directRealResolveTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "direct_real_resolve_total",
			Help:        "The total number of queries resolved directly by realResolver (static match or learned real classification, or bypass)",
			ConstLabels: lb,
		}),
		directFakeResolveTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "direct_fake_resolve_total",
			Help:        "The total number of queries resolved directly by fakeResolver (static match, learned fake classification, or uncacheable ordinary query)",
			ConstLabels: lb,
		}),
		dualResolveTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "dual_resolve_total",
			Help:        "The total number of unknown eligible queries resolved initially via fake resolver",
			ConstLabels: lb,
		}),
		realResolverMatchedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "real_resolver_matched_total",
			Help:        "The total number of learned responses whose matching addresses all matched ip_matcher",
			ConstLabels: lb,
		}),
		domainLearnTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "domain_learn_total",
			Help:        "The total number of domains learned as real and cached",
			ConstLabels: lb,
		}),
		domainLearnFailedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "domain_learn_failed_total",
			Help:        "The total number of times learning attempts without a usable classification (legacy real failure counter)",
			ConstLabels: lb,
		}),
		fakeipDomainLearnTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "fakeip_domain_learn_total",
			Help:        "The total number of domains learned as fake and cached",
			ConstLabels: lb,
		}),
		fakeipDomainLearnFailedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "fakeip_domain_learn_failed_total",
			Help:        "The total number of times fake cache insertion failures (legacy; bounded cache insertions cannot fail)",
			ConstLabels: lb,
		}),
	}

	// Preserve the old metric names, now reporting live learned cache entries;
	// static providers remain read-only and are not counted.
	s.domainSetSize = prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "domain_set_size", Help: "Live learned real classification entries (not static domain_set)", ConstLabels: lb,
	}, func() float64 { real, _ := s.cache.counts(); return float64(real) })
	s.fakeIPDomainSetSize = prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "fakeip_domain_set_size", Help: "Live learned fake classification entries (not static fakeip_domain_set)", ConstLabels: lb,
	}, func() float64 { _, fake := s.cache.counts(); return float64(fake) })
	counter := func(name, help string) prometheus.Counter {
		return prometheus.NewCounter(prometheus.CounterOpts{Name: name, Help: help, ConstLabels: lb})
	}
	s.cacheHitTotal = counter("cache_hit_total", "Learned classification cache hits")
	s.learnDroppedTotal = counter("learn_dropped_total", "Learning skipped due to concurrency limit or shutdown")
	s.learnSkippedTotal = counter("learn_skipped_total", "Learning skipped for non-reusable queries or responses")
	s.learnCoalescedTotal = counter("learn_coalesced_total", "Queries sharing an existing background learning operation")
	s.learnInflight = prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "learn_inflight", Help: "Current background learning operations", ConstLabels: lb},
		func() float64 { s.mu.Lock(); defer s.mu.Unlock(); return float64(len(s.flights)) })
	s.cacheEvictionTotal = prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "cache_eviction_total", Help: "Learned classifications evicted by capacity", ConstLabels: lb},
		func() float64 { return float64(s.cache.evictionCount()) })

	// 注册指标
	if err := s.RegMetricsTo(prometheus.WrapRegistererWithPrefix(PluginType+"_", bp.M().GetMetricsReg())); err != nil {
		return nil, fmt.Errorf("failed to register metrics: %w", err)
	}

	s.learnCtx, s.cancel = context.WithCancel(context.Background())
	return s, nil
}

var _ sequence.Executable = (*forwardFakeIP)(nil)

func (f *forwardFakeIP) Exec(ctx context.Context, qCtx *query_context.Context) error {
	return f.doForward(ctx, qCtx)
}

// getDomainType 确定域名应该使用哪种类型的解析方法
func (f *forwardFakeIP) getDomainType(domainName string) string {
	// 优先检查是否在RealIP域名集中
	if f.domainSet != nil {
		if _, ok := f.domainSet.GetDomainMatcher().Match(domainName); ok {
			return "real"
		}
	}

	// 其次检查是否在FakeIP域名集中
	if f.fakeIPDomainSet != nil {
		if _, ok := f.fakeIPDomainSet.GetDomainMatcher().Match(domainName); ok {
			return "fake"
		}
	}

	// 都不在，需要双解析
	return "dual"
}

// execDirectResolver 执行直接解析（根据类型使用Real或Fake解析器）
func (f *forwardFakeIP) execDirectResolver(ctx context.Context, qCtx *query_context.Context, resolverType string) error {
	var resolver sequence.Executable
	switch resolverType {
	case "real":
		resolver = f.realResolver
		f.directRealResolveTotal.Inc()
	case "fake":
		resolver = f.fakeResolver
		f.directFakeResolveTotal.Inc()
	default:
		return fmt.Errorf("unknown resolver type: %s", resolverType)
	}

	return resolver.Exec(ctx, qCtx)
}

// positiveOrDefault keeps existing configurations compatible. Zero means default.
func positiveOrDefault(n, def int) (int, error) {
	if n < 0 {
		return 0, errors.New("must not be negative")
	}
	if n == 0 {
		return def, nil
	}
	return n, nil
}

func durationSeconds(n, def int) (time.Duration, error) {
	n, err := positiveOrDefault(n, def)
	if err != nil {
		return 0, err
	}
	if uint64(n) > uint64((1<<63-1)/time.Second) {
		return 0, errors.New("seconds overflow time.Duration")
	}
	return time.Duration(n) * time.Second, nil
}

func isPlainOPT(opt *dns.OPT) bool {
	return opt == nil || (len(opt.Option) == 0 && opt.Hdr.Ttl == 0)
}

// needsRealOnUnknown guards non-standard and DNSSEC queries. It is separate
// from learning eligibility: an ordinary query can still be sent to FakeIP
// without participating in shared background work or the learned cache.
func needsRealOnUnknown(qCtx *query_context.Context) bool {
	q := qCtx.Q()
	if q.Truncated || q.CheckingDisabled || q.AuthenticatedData || q.Authoritative ||
		q.RecursionAvailable || q.Zero || q.Rcode != dns.RcodeSuccess || len(q.Answer) != 0 || len(q.Ns) != 0 {
		return true
	}
	if _, ok := dns.IsDomainName(q.Question[0].Name); !ok {
		return true
	}
	if opt := qCtx.ClientOpt(); opt != nil && (opt.Do() || opt.Version() != 0) {
		return true
	}
	if len(q.Extra) > 1 {
		return true
	}
	for _, rr := range q.Extra {
		opt, ok := rr.(*dns.OPT)
		// Signed/extended query types cannot safely be synthesized.
		if !ok || opt.Do() || opt.Version() != 0 {
			return true
		}
	}
	return false
}

// learningKey excludes messages whose answers may depend on query attributes
// we cannot safely reuse. Client and ingress scope keep classifications and
// coalesced fallback responses isolated when one plugin serves several clients.
func learningKey(qCtx *query_context.Context) (string, bool) {
	q := qCtx.Q()
	if qCtx.HasPrivateState() || q == nil || len(q.Question) != 1 || q.Response || q.Opcode != dns.OpcodeQuery ||
		q.Truncated || q.CheckingDisabled || q.AuthenticatedData || q.Authoritative || q.RecursionAvailable || q.Zero ||
		q.Rcode != dns.RcodeSuccess || len(q.Answer) != 0 || len(q.Ns) != 0 ||
		!isPlainOPT(qCtx.ClientOpt()) || !isPlainOPT(qCtx.RespOpt()) || qCtx.R() != nil {
		return "", false
	}
	question := q.Question[0]
	if question.Qclass != dns.ClassINET || (question.Qtype != dns.TypeA && question.Qtype != dns.TypeAAAA) {
		return "", false
	}
	if _, ok := dns.IsDomainName(question.Name); !ok {
		return "", false
	}
	var udpSize uint16
	if len(q.Extra) > 1 {
		return "", false
	}
	for _, rr := range q.Extra {
		opt, ok := rr.(*dns.OPT)
		if !ok || !isPlainOPT(opt) {
			return "", false
		}
		udpSize = opt.UDPSize()
	}
	var clientUDPSize, respUDPSize uint16
	if opt := qCtx.RespOpt(); opt != nil {
		respUDPSize = opt.UDPSize()
	}
	clientEDNS := qCtx.ClientOpt() != nil
	if clientEDNS {
		clientUDPSize = qCtx.ClientOpt().UDPSize()
	}
	meta := qCtx.ServerMeta
	if len(meta.ServerName) > 253 || len(meta.UrlPath) > 1024 {
		return "", false
	}
	return fmt.Sprintf("%q/%d/%d/%t/%d/%t/%d/%d/%q/%t/%q/%q",
		dns.CanonicalName(question.Name), question.Qtype, question.Qclass,
		q.RecursionDesired, udpSize, clientEDNS, clientUDPSize, respUDPSize, meta.ClientAddr.String(), meta.FromUDP,
		meta.ServerName, meta.UrlPath), true
}

// responseMatches validates the question before using a result for fallback or
// classification. DNS IDs are rewritten for each waiter's own query.
func responseMatches(r *dns.Msg, question dns.Question) bool {
	return r != nil && r.Response && r.Opcode == dns.OpcodeQuery && !r.Truncated &&
		len(r.Question) == 1 && r.Question[0].Qclass == question.Qclass &&
		r.Question[0].Qtype == question.Qtype &&
		dns.CanonicalName(r.Question[0].Name) == dns.CanonicalName(question.Name)
}

// classify learns only NOERROR responses with valid, reachable address records
// of the requested family. Every such address must match to classify as real.
// A CNAME chain contributes its minimum TTL as well as the final address set.
// Ambiguous, looping or DNAME answers are conservatively not learned.
func (f *forwardFakeIP) classify(r *dns.Msg, question dns.Question) (real bool, ttl time.Duration, ok bool) {
	if f.ipMatcher == nil || !responseMatches(r, question) || r.Rcode != dns.RcodeSuccess {
		return false, 0, false
	}
	type alias struct {
		target string
		ttl    uint32
	}
	aliases := make(map[string]alias)
	for _, rr := range r.Answer {
		if rr == nil || rr.Header().Class != question.Qclass {
			return false, 0, false
		}
		switch v := rr.(type) {
		case *dns.DNAME:
			return false, 0, false
		case *dns.CNAME:
			name := dns.CanonicalName(v.Hdr.Name)
			target := dns.CanonicalName(v.Target)
			if _, valid := dns.IsDomainName(v.Target); !valid {
				return false, 0, false
			}
			if previous, exists := aliases[name]; exists {
				if previous.target != target {
					return false, 0, false
				}
				if previous.ttl < v.Hdr.Ttl {
					aliases[name] = previous
					continue
				}
			}
			aliases[name] = alias{target, v.Hdr.Ttl}
		}
	}
	name := dns.CanonicalName(question.Name)
	minTTL := uint32(^uint32(0))
	seen := make(map[string]bool)
	for {
		a, exists := aliases[name]
		if !exists {
			break
		}
		if seen[name] {
			return false, 0, false
		}
		seen[name] = true
		if a.ttl < minTTL {
			minTTL = a.ttl
		}
		name = a.target
	}
	found, allMatch := false, true
	for _, rr := range r.Answer {
		// A CNAME owner cannot simultaneously own address data, even of
		// the other family. Reject such contradictory answers entirely.
		switch rr.(type) {
		case *dns.A, *dns.AAAA:
			if _, conflict := aliases[dns.CanonicalName(rr.Header().Name)]; conflict {
				return false, 0, false
			}
		}
		var addr netip.Addr
		var valid bool
		switch v := rr.(type) {
		case *dns.A:
			if question.Qtype != dns.TypeA {
				continue
			}
			addr, valid = netip.AddrFromSlice(v.A)
			if !valid || !addr.Unmap().Is4() {
				return false, 0, false
			}
			addr = addr.Unmap()
		case *dns.AAAA:
			if question.Qtype != dns.TypeAAAA {
				continue
			}
			addr, valid = netip.AddrFromSlice(v.AAAA)
			if !valid || !addr.Is6() {
				return false, 0, false
			}
		default:
			continue
		}
		// Unrelated address records are not evidence for this query.
		if dns.CanonicalName(rr.Header().Name) != name {
			continue
		}
		found = true
		if rr.Header().Ttl < minTTL {
			minTTL = rr.Header().Ttl
		}
		if !f.ipMatcher.Match(addr) {
			allMatch = false
		}
	}
	if !found || minTTL == 0 {
		return false, 0, false
	}
	ttl = time.Duration(minTTL) * time.Second
	if ttl > f.maxLearnTTL {
		ttl = f.maxLearnTTL
	}
	return allMatch, ttl, ttl > 0
}

func (f *forwardFakeIP) doForward(ctx context.Context, qCtx *query_context.Context) error {
	f.queryTotal.Inc()
	if qCtx == nil || qCtx.Q() == nil || len(qCtx.Q().Question) == 0 {
		return errors.New("forward_fakeip: missing question")
	}
	q := qCtx.Q()
	question := q.Question[0]
	queryID := q.Id
	if len(q.Question) != 1 || q.Response || q.Opcode != dns.OpcodeQuery || question.Qclass != dns.ClassINET ||
		(question.Qtype != dns.TypeA && question.Qtype != dns.TypeAAAA) {
		return f.execDirectResolver(ctx, qCtx, "real")
	}
	// Explicit static policy takes precedence over learned data.
	if rt := f.getDomainType(question.Name); rt != "dual" {
		return f.execDirectResolver(ctx, qCtx, rt)
	}
	key, reusable := learningKey(qCtx)
	if !reusable {
		f.learnSkippedTotal.Inc()
		if needsRealOnUnknown(qCtx) {
			return f.execDirectResolver(ctx, qCtx, "real")
		}
		// Ordinary unknown A/AAAA requests still take the FakeIP path, even
		// if their ECS/private state or other metadata prevent safe learning.
		return f.execDirectResolver(ctx, qCtx, "fake")
	}

	// Serialize admission with flight completion. The cache lookup and flight
	// creation must be atomic with respect to published classifications.
	f.mu.Lock()
	if real, ok := f.cache.get(key); ok {
		f.mu.Unlock()
		f.cacheHitTotal.Inc()
		if real {
			return f.execDirectResolver(ctx, qCtx, "real")
		}
		return f.execDirectResolver(ctx, qCtx, "fake")
	}
	f.dualResolveTotal.Inc()
	flight := f.flights[key]
	switch {
	case flight != nil:
		f.learnCoalescedTotal.Inc()
	case f.closed || len(f.flights) >= f.maxConcurrentLearns:
		f.learnDroppedTotal.Inc()
	default:
		// Copy before the foreground resolver can mutate the message.
		// Copy keeps read-only server and client metadata; remove stale response.
		realQuery := qCtx.Copy()
		realQuery.SetResponse(nil)
		learnCtx, cancel := context.WithTimeout(query_context.WithBoundedWork(f.learnCtx), f.learnTimeout)
		flight = &learnFlight{done: make(chan struct{}), ctx: learnCtx}
		f.flights[key] = flight
		f.wg.Add(1)
		go f.learn(key, flight, cancel, realQuery, question)
	}
	f.mu.Unlock()

	// The primary path never waits for real DNS.
	err := f.fakeResolver.Exec(ctx, qCtx)
	if err == nil {
		r := qCtx.R()
		if responseMatches(r, question) && (r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError) {
			return nil
		}
		err = errors.New("forward_fakeip: fake resolver returned no usable response")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if flight == nil {
		return err
	}

	// Bounded fallback joins existing work only, never starts unbounded real
	// resolution when capacity is exhausted. Copy the published response
	// separately for each consumer (DNS Msg ID / question vary by request).
	select {
	case <-flight.done:
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if flight.resp == nil {
			return err
		}
		flight.applyResponse(qCtx, queryID, question)
		return nil
	case <-flight.ctx.Done():
		// Completion and cancellation can race; prefer a completed result.
		select {
		case <-flight.done:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if flight.resp != nil {
				flight.applyResponse(qCtx, queryID, question)
				return nil
			}
		default:
		}
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// applyResponse restores the real branch's response and client OPT independently
// for each waiter. Initial EDNS state is included in the coalescing key, and
// the client's original DNS message ID and question case are always restored.
func (flight *learnFlight) applyResponse(qCtx *query_context.Context, queryID uint16, question dns.Question) {
	r := flight.resp.Copy()
	r.Id = queryID
	r.Question = []dns.Question{question}
	qCtx.SetResponse(r)
	if opt := qCtx.RespOpt(); opt != nil && flight.respOpt != nil {
		*opt = *dns.Copy(flight.respOpt).(*dns.OPT)
	}
}

func (f *forwardFakeIP) learn(key string, flight *learnFlight, cancel context.CancelFunc,
	qCtx *query_context.Context, question dns.Question) {
	defer f.wg.Done()
	defer cancel()
	started := time.Now()
	err := f.realResolver.Exec(flight.ctx, qCtx)
	late := flight.ctx.Err() != nil
	var resp *dns.Msg
	var respOpt *dns.OPT
	var real bool
	var ttl time.Duration
	var learned bool
	// A bounded resolver may obtain a successful winner before its deadline,
	// then spend the remaining time joining canceled sibling work. Trust its
	// successful return for classification, but never serve a late fallback
	// response or learn after the plugin's service lifetime was canceled.
	if err == nil && f.learnCtx.Err() == nil {
		r := qCtx.R()
		if responseMatches(r, question) && (r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError) {
			if !late {
				// Do not share mutable query context or response across goroutines.
				resp = r.Copy()
				if opt := qCtx.RespOpt(); opt != nil {
					respOpt = dns.Copy(opt).(*dns.OPT)
				}
				if opt := qCtx.UpstreamOpt(); opt != nil {
					resp.Extra = append(resp.Extra, dns.Copy(opt))
				}
			}
			if isPlainOPT(qCtx.UpstreamOpt()) {
				real, ttl, learned = f.classify(r, question)
				if learned && late {
					// The exact upstream receipt time is not available through
					// arbitrary executable chains. Deduct the full elapsed time
					// conservatively, including sibling cleanup, rather than
					// extending an already-aged classification's lifetime.
					ttl -= time.Since(started)
					learned = ttl > 0
				}
			}
		}
	}
	f.mu.Lock()
	if learned && !f.closed {
		f.cache.put(key, real, ttl)
		if real {
			f.realResolverMatchedTotal.Inc()
			f.domainLearnTotal.Inc()
		} else {
			f.fakeipDomainLearnTotal.Inc()
		}
	} else {
		f.domainLearnFailedTotal.Inc()
		f.learnSkippedTotal.Inc()
	}
	if !f.closed {
		flight.resp = resp
		flight.respOpt = respOpt
	}
	delete(f.flights, key)
	close(flight.done)
	f.mu.Unlock()
}

// Close stops admission, cancels outstanding work and waits for workers before
// the plugin is discarded. No WaitGroup.Add can race Wait after closed is set.
func (f *forwardFakeIP) Close() error {
	f.mu.Lock()
	f.closed = true
	f.cancel()
	f.mu.Unlock()
	f.wg.Wait()
	return nil
}

func (f *forwardFakeIP) RegMetricsTo(r prometheus.Registerer) error {
	for _, collector := range [...]prometheus.Collector{
		f.queryTotal,
		f.directRealResolveTotal,
		f.directFakeResolveTotal,
		f.dualResolveTotal,
		f.realResolverMatchedTotal,
		f.domainLearnTotal,
		f.domainLearnFailedTotal,
		f.fakeipDomainLearnTotal,
		f.fakeipDomainLearnFailedTotal,
		f.domainSetSize,
		f.fakeIPDomainSetSize,
		f.cacheHitTotal,
		f.learnDroppedTotal,
		f.learnSkippedTotal,
		f.learnCoalescedTotal,
		f.learnInflight,
		f.cacheEvictionTotal,
	} {
		if err := r.Register(collector); err != nil {
			return err
		}
	}
	return nil
}
