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
	FakeResolver    string `yaml:"fake_resolver"`     // FakeIP resolver
	RealResolver    string `yaml:"real_resolver"`     // RealIP resolver
	DomainSet       string `yaml:"domain_set"`        // 已知域名集合，如果域名在此集合中，将直接使用RealIP解析
	FakeIPDomainSet string `yaml:"fakeip_domain_set"` // FakeIP域名集合，如果域名在此集合中，将直接使用FakeIP解析
	IPMatcher       string `yaml:"ip_matcher"`        // IP匹配器，用于检查RealIP是否在特定IP集合中
}

type forwardFakeIP struct {
	logger          *zap.Logger
	fakeResolver    sequence.Executable
	realResolver    sequence.Executable
	domainSet       data_provider.WriteableDomainMatcherProvider
	fakeIPDomainSet data_provider.WriteableDomainMatcherProvider
	ipMatcher       netlist.Matcher
	lock            sync.Mutex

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

	// 获取FakeIPDomainSet
	var fakeIPDS data_provider.WriteableDomainMatcherProvider
	if len(args.FakeIPDomainSet) > 0 {
		provider, _ := bp.M().GetPlugin(args.FakeIPDomainSet).(data_provider.WriteableDomainMatcherProvider)
		if provider == nil {
			return nil, fmt.Errorf("%s is not a WriteableDomainMatcherProvider", args.FakeIPDomainSet)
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
		logger:          bp.L(),
		fakeResolver:    fr,
		realResolver:    rr,
		domainSet:       ds,
		fakeIPDomainSet: fakeIPDS,
		ipMatcher:       ipm,

		// 初始化指标
		queryTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "query_total",
			Help:        "The total number of processed queries",
			ConstLabels: lb,
		}),
		directRealResolveTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "direct_real_resolve_total",
			Help:        "The total number of queries resolved directly by realResolver (domain is in domain_set)",
			ConstLabels: lb,
		}),
		directFakeResolveTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "direct_fake_resolve_total",
			Help:        "The total number of queries resolved directly by fakeResolver (domain is in fakeip_domain_set)",
			ConstLabels: lb,
		}),
		dualResolveTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "dual_resolve_total",
			Help:        "The total number of queries needed to be resolved by both resolvers",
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
		fakeipDomainLearnTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "fakeip_domain_learn_total",
			Help:        "The total number of domains successfully learned and added to fakeip_domain_set",
			ConstLabels: lb,
		}),
		fakeipDomainLearnFailedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "fakeip_domain_learn_failed_total",
			Help:        "The total number of times failing to add domain to fakeip_domain_set",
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

	// 初始化fakeIPDomainSetSize
	s.fakeIPDomainSetSize = prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name:        "fakeip_domain_set_size",
		Help:        "The current number of domains in fakeip_domain_set",
		ConstLabels: lb,
	}, func() float64 {
		if fakeIPDS == nil {
			return 0
		}
		return float64(fakeIPDS.Len())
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

	// 首先检查域名是否在两个域名集合中
	var isDomainInRealSet, isDomainInFakeSet bool
	domainName := ""

	// 获取查询的域名
	if len(qCtx.Q().Question) > 0 {
		domainName = qCtx.Q().Question[0].Name
	}

	// 检查域名是否在RealIP域名集中
	if f.domainSet != nil {
		domainMatcher := f.domainSet.GetDomainMatcher()
		if _, ok := domainMatcher.Match(domainName); ok {
			isDomainInRealSet = true
		}
	}

	// 检查域名是否在FakeIP域名集中
	if !isDomainInRealSet && f.fakeIPDomainSet != nil {
		domainMatcher := f.fakeIPDomainSet.GetDomainMatcher()
		if _, ok := domainMatcher.Match(domainName); ok {
			isDomainInFakeSet = true
		}
	}

	// 如果域名在RealIP域名集中，直接使用RealResolver
	if isDomainInRealSet {
		f.directRealResolveTotal.Inc()
		err := f.realResolver.Exec(ctx, qCtx)
		if err != nil {
			return err
		}
		return nil
	}

	// 如果域名在FakeIP域名集中，直接使用FakeResolver
	if isDomainInFakeSet {
		f.directFakeResolveTotal.Inc()
		err := f.fakeResolver.Exec(ctx, qCtx)
		if err != nil {
			return err
		}
		return nil
	}

	// 否则同时调用两个resolver（双解析）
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
			f.logger.Debug("real resolver error", qCtxR.InfoField(), zap.Error(err))
			return
		}

		r := qCtxR.R()
		if r == nil {
			return
		}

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
				if err := f.addDomainTo(qCtx.Q(), f.domainSet, "domain_set"); err != nil {
					f.domainLearnFailedTotal.Inc()
				} else {
					f.domainLearnTotal.Inc()
				}
			} else {
				// 如果IP不匹配，将域名添加到fakeIPDomainSet
				if f.fakeIPDomainSet != nil {
					if err := f.addDomainTo(qCtx.Q(), f.fakeIPDomainSet, "fakeip_domain_set"); err != nil {
						f.fakeipDomainLearnFailedTotal.Inc()
					} else {
						f.fakeipDomainLearnTotal.Inc()
					}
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
		// 如果FakeIP解析失败，尝试等待RealIP结果
		select {
		case r := <-respChan:
			qCtx.SetResponse(r)
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}

	// FakeIP解析成功，直接返回结果
	return nil
}

// addDomainTo 是一个通用函数，用于将域名添加到指定的域名集合中
func (f *forwardFakeIP) addDomainTo(q *dns.Msg, domainSet data_provider.WriteableDomainMatcherProvider, setName string) error {
	if domainSet == nil || len(q.Question) == 0 {
		return nil
	}

	// 获取第一个问题的域名
	domainName := q.Question[0].Name

	// 添加到指定的域名集合
	f.lock.Lock()
	defer f.lock.Unlock()

	m := domain.NewDomainMixMatcher()
	m.SetDefaultMatcher(domain.MatcherFull)
	err := m.Add(domainName, struct{}{})
	if err != nil {
		f.logger.Error("failed to add domain to matcher", zap.String("domain", domainName), zap.Error(err))
		return err
	}

	err = domainSet.Add([]string{domainName}, m)
	if err != nil {
		f.logger.Error("failed to add domain to "+setName, zap.String("domain", domainName), zap.Error(err))
	} else {
		f.logger.Info("added domain to "+setName, zap.String("domain", domainName))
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
	} {
		if err := r.Register(collector); err != nil {
			return err
		}
	}
	return nil
}
