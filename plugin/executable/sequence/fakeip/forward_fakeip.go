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
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/domain"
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
	defaultParallelTimeout = time.Second * 5
)

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() any { return new(Args) })
}

type Args struct {
	FakeResolver string `yaml:"fake_resolver"` // FakeIP resolver
	RealResolver string `yaml:"real_resolver"` // RealIP resolver
	DomainSet    string `yaml:"domain_set"`    // 已知域名集合，如果域名在此集合中，将直接使用RealIP解析
	IPMatcher    string `yaml:"ip_matcher"`    // IP匹配器，用于检查RealIP是否在特定IP集合中
}

type forwardFakeIP struct {
	logger       *zap.Logger
	fakeResolver sequence.Executable
	realResolver sequence.Executable
	domainSet    data_provider.WriteableDomainMatcherProvider
	ipMatcher    netlist.Matcher
	lock         sync.Mutex

	// Metrics
	queryTotal               prometheus.Counter
	directResolveTotal       prometheus.Counter
	dualResolveTotal         prometheus.Counter
	fakeResolverSuccessTotal prometheus.Counter
	fakeResolverFailedTotal  prometheus.Counter
	realResolverSuccessTotal prometheus.Counter
	realResolverFailedTotal  prometheus.Counter
	realResolverMatchedTotal prometheus.Counter
	domainLearnTotal         prometheus.Counter
	domainLearnFailedTotal   prometheus.Counter
	domainSetSize            prometheus.GaugeFunc
}

func Init(bp *coremain.BP, args any) (any, error) {
	return newForwardFakeIPPlugin(bp, args.(*Args))
}

func newForwardFakeIPPlugin(bp *coremain.BP, args *Args) (*forwardFakeIP, error) {
	if len(args.FakeResolver) == 0 || len(args.RealResolver) == 0 {
		return nil, errors.New("args missing fake_resolver or real_resolver")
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

	var ds data_provider.WriteableDomainMatcherProvider
	if len(args.DomainSet) > 0 {
		provider, _ := bp.M().GetPlugin(args.DomainSet).(data_provider.WriteableDomainMatcherProvider)
		if provider == nil {
			return nil, fmt.Errorf("%s is not a WriteableDomainMatcherProvider", args.DomainSet)
		}
		ds = provider
	} else {
		return nil, errors.New("domain_set is required")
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
		logger:       bp.L(),
		fakeResolver: fr,
		realResolver: rr,
		domainSet:    ds,
		ipMatcher:    ipm,

		// 初始化指标
		queryTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "query_total",
			Help:        "The total number of processed queries",
			ConstLabels: lb,
		}),
		directResolveTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "direct_resolve_total",
			Help:        "The total number of queries resolved directly by realResolver (domain is in domain_set)",
			ConstLabels: lb,
		}),
		dualResolveTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "dual_resolve_total",
			Help:        "The total number of queries needed to be resolved by both resolvers",
			ConstLabels: lb,
		}),
		fakeResolverSuccessTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "fake_resolver_success_total",
			Help:        "The total number of queries successfully resolved by fakeResolver",
			ConstLabels: lb,
		}),
		fakeResolverFailedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "fake_resolver_failed_total",
			Help:        "The total number of queries failed to be resolved by fakeResolver",
			ConstLabels: lb,
		}),
		realResolverSuccessTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "real_resolver_success_total",
			Help:        "The total number of queries successfully resolved by realResolver",
			ConstLabels: lb,
		}),
		realResolverFailedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "real_resolver_failed_total",
			Help:        "The total number of queries failed to be resolved by realResolver",
			ConstLabels: lb,
		}),
		realResolverMatchedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "real_resolver_matched_total",
			Help:        "The total number of times that realResolver's IP matched ip_matcher",
			ConstLabels: lb,
		}),
		domainLearnTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "domain_learn_total",
			Help:        "The total number of domains successfully learned and added to domain_set",
			ConstLabels: lb,
		}),
		domainLearnFailedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "domain_learn_failed_total",
			Help:        "The total number of times failing to add domain to domain_set",
			ConstLabels: lb,
		}),
	}

	// 单独初始化domainSetSize，这样可以在闭包中捕获ds变量
	s.domainSetSize = prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name:        "domain_set_size",
		Help:        "The current number of domains in domain_set",
		ConstLabels: lb,
	}, func() float64 {
		if ds == nil {
			return 0
		}
		return float64(ds.Len())
	})

	// 注册指标
	if err := s.RegMetricsTo(prometheus.WrapRegistererWithPrefix(PluginType+"_", bp.M().GetMetricsReg())); err != nil {
		return nil, fmt.Errorf("failed to register metrics: %w", err)
	}

	return s, nil
}

var _ sequence.Executable = (*forwardFakeIP)(nil)

func (f *forwardFakeIP) Exec(ctx context.Context, qCtx *query_context.Context) error {
	return f.doForward(ctx, qCtx)
}

func (f *forwardFakeIP) doForward(ctx context.Context, qCtx *query_context.Context) error {
	// 增加查询总数
	f.queryTotal.Inc()

	// 首先检查域名是否在domain_set中
	var isDomainInSet bool
	if f.domainSet != nil {
		domainMatcher := f.domainSet.GetDomainMatcher()
		for _, question := range qCtx.Q().Question {
			if _, ok := domainMatcher.Match(question.Name); ok {
				isDomainInSet = true
				break
			}
		}
	}

	// 如果域名在已知集合中，直接使用RealResolver
	if isDomainInSet {
		f.directResolveTotal.Inc()
		err := f.realResolver.Exec(ctx, qCtx)
		if err != nil {
			f.realResolverFailedTotal.Inc()
			return err
		}
		if qCtx.R() != nil {
			f.realResolverSuccessTotal.Inc()
		}
		return nil
	}

	// 否则同时调用两个resolver
	f.dualResolveTotal.Inc()
	qCtxR := qCtx.Copy()
	respChan := make(chan *dns.Msg, 1)
	doneChan := make(chan struct{})
	defer close(doneChan)

	// 启动RealIP解析协程
	go func() {
		ctx, cancel := makeDdlCtx(ctx, defaultParallelTimeout)
		defer cancel()

		err := f.realResolver.Exec(ctx, qCtxR)
		if err != nil {
			f.realResolverFailedTotal.Inc()
			f.logger.Debug("real resolver error", qCtxR.InfoField(), zap.Error(err))
			return
		}

		r := qCtxR.R()
		if r == nil {
			return
		}
		f.realResolverSuccessTotal.Inc()

		// 检查RealIP是否在指定的IP集合中
		if f.ipMatcher != nil {
			matched := false
			for _, rr := range r.Answer {
				var ip net.IP
				switch rr := rr.(type) {
				case *dns.A:
					ip = rr.A
				case *dns.AAAA:
					ip = rr.AAAA
				default:
					continue
				}
				addr, ok := netip.AddrFromSlice(ip)
				if ok && f.ipMatcher.Match(addr) {
					matched = true
					f.realResolverMatchedTotal.Inc()
					break
				}
			}

			// 如果IP匹配，将域名添加到domain_set
			if matched {
				if err := f.addDomainToSet(qCtx.Q()); err != nil {
					f.domainLearnFailedTotal.Inc()
				} else {
					f.domainLearnTotal.Inc()
				}
			}
		}

		// 将RealIP结果发送到通道
		select {
		case respChan <- r:
		case <-doneChan:
		}
	}()

	// 主线程走FakeIP解析
	err := f.fakeResolver.Exec(ctx, qCtx)
	if err != nil {
		f.fakeResolverFailedTotal.Inc()
		// 如果FakeIP解析失败，尝试等待RealIP结果
		select {
		case r := <-respChan:
			qCtx.SetResponse(r)
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	} else if qCtx.R() != nil {
		f.fakeResolverSuccessTotal.Inc()
	}

	// FakeIP解析成功，直接返回结果
	return nil
}

func (f *forwardFakeIP) addDomainToSet(q *dns.Msg) error {
	if f.domainSet == nil || len(q.Question) == 0 {
		return nil
	}

	// 获取第一个问题的域名
	domainName := q.Question[0].Name

	// 添加到domain_set
	f.lock.Lock()
	defer f.lock.Unlock()

	m := domain.NewDomainMixMatcher()
	m.SetDefaultMatcher(domain.MatcherFull)
	err := m.Add(domainName, struct{}{})
	if err != nil {
		f.logger.Error("failed to add domain to matcher", zap.String("domain", domainName), zap.Error(err))
		return err
	}

	err = f.domainSet.Add([]string{domainName}, m)
	if err != nil {
		f.logger.Error("failed to add domain to domain_set", zap.String("domain", domainName), zap.Error(err))
	} else {
		f.logger.Info("added domain to domain_set", zap.String("domain", domainName))
	}
	return err
}

func makeDdlCtx(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	ddl, ok := ctx.Deadline()
	if !ok {
		ddl = time.Now().Add(timeout)
	}
	return context.WithDeadline(context.Background(), ddl)
}

func (f *forwardFakeIP) RegMetricsTo(r prometheus.Registerer) error {
	for _, collector := range [...]prometheus.Collector{
		f.queryTotal,
		f.directResolveTotal,
		f.dualResolveTotal,
		f.fakeResolverSuccessTotal,
		f.fakeResolverFailedTotal,
		f.realResolverSuccessTotal,
		f.realResolverFailedTotal,
		f.realResolverMatchedTotal,
		f.domainLearnTotal,
		f.domainLearnFailedTotal,
		f.domainSetSize,
	} {
		if err := r.Register(collector); err != nil {
			return err
		}
	}
	return nil
}
