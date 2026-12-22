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

package fallback

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

const PluginType = "fallback"

const (
	defaultParallelTimeout   = time.Second * 5
	defaultFallbackThreshold = time.Millisecond * 500
)

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() any { return new(Args) })
}

type fallback struct {
	logger               *zap.Logger
	primary              sequence.Executable
	secondary            sequence.Executable
	fastFallbackDuration time.Duration
	alwaysStandby        bool
}

type Args struct {
	// Primary exec sequence.
	Primary string `yaml:"primary"`
	// Secondary exec sequence.
	Secondary string `yaml:"secondary"`

	// Threshold in milliseconds. Default is 500.
	Threshold int `yaml:"threshold"`

	// AlwaysStandby: secondary should always stand by in fallback.
	AlwaysStandby bool `yaml:"always_standby"`
}

func Init(bp *coremain.BP, args any) (any, error) {
	return newFallbackPlugin(bp, args.(*Args))
}

func newFallbackPlugin(bp *coremain.BP, args *Args) (*fallback, error) {
	if len(args.Primary) == 0 || len(args.Secondary) == 0 {
		return nil, errors.New("args missing primary or secondary")
	}

	pe := sequence.ToExecutable(bp.M().GetPlugin(args.Primary))
	if pe == nil {
		return nil, fmt.Errorf("can not find primary executable %s", args.Primary)
	}
	se := sequence.ToExecutable(bp.M().GetPlugin(args.Secondary))
	if se == nil {
		return nil, fmt.Errorf("can not find secondary executable %s", args.Secondary)
	}
	threshold := time.Duration(args.Threshold) * time.Millisecond
	if threshold <= 0 {
		threshold = defaultFallbackThreshold
	}

	s := &fallback{
		logger:               bp.L(),
		primary:              pe,
		secondary:            se,
		fastFallbackDuration: threshold,
		alwaysStandby:        args.AlwaysStandby,
	}
	return s, nil
}

var (
	ErrFailed = errors.New("no valid response from both primary and secondary")
)

var _ sequence.Executable = (*fallback)(nil)

func (f *fallback) Exec(ctx context.Context, qCtx *query_context.Context) error {
	return f.doFallback(ctx, qCtx)
}

func (f *fallback) doFallback(ctx context.Context, qCtx *query_context.Context) error {
	bounded := query_context.IsBoundedWork(ctx)
	var wg sync.WaitGroup
	if bounded {
		// The learning worker owns the budget for both branches. Cancel and
		// join them before handing that budget back to the caller.
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer func() { cancel(); wg.Wait() }()
		wg.Add(2)
	}
	type result struct {
		response    *dns.Msg
		upstreamOpt *dns.OPT
		respOpt     *dns.OPT
	}
	respChan := make(chan result, 2)
	makeResult := func(q *query_context.Context) result {
		r := result{response: q.R()}
		if bounded && r.response != nil {
			r.response = r.response.Copy()
			if opt := q.UpstreamOpt(); opt != nil {
				r.upstreamOpt = dns.Copy(opt).(*dns.OPT)
			}
			if opt := q.RespOpt(); opt != nil {
				r.respOpt = dns.Copy(opt).(*dns.OPT)
			}
		}
		return r
	}
	primFailed := make(chan struct{})
	primDone := make(chan struct{})

	// primary goroutine.
	qCtxP := qCtx.Copy()
	go func() {
		if bounded {
			defer wg.Done()
		}
		qCtx := qCtxP
		ctx, cancel := makeDdlCtx(ctx, defaultParallelTimeout)
		defer cancel()
		err := f.primary.Exec(ctx, qCtx)
		if err != nil && !bounded {
			f.logger.Warn("primary error", qCtx.InfoField(), zap.Error(err))
		}

		r := qCtx.R()
		if err != nil || r == nil {
			close(primFailed)
			respChan <- result{}
		} else {
			close(primDone)
			respChan <- makeResult(qCtx)
		}
	}()

	// Secondary goroutine.
	qCtxS := qCtx.Copy()
	go func() {
		if bounded {
			defer wg.Done()
		}
		timer := pool.GetTimer(f.fastFallbackDuration)
		defer pool.ReleaseTimer(timer)
		if !f.alwaysStandby { // not always standby, wait here.
			// A nil done channel preserves the original foreground wait.
			var done <-chan struct{}
			if bounded {
				done = ctx.Done()
			}
			select {
			case <-done:
				return
			case <-primDone: // primary is done, no need to exec this.
				return
			case <-primFailed: // primary failed
			case <-timer.C: // timed out
			}
		}

		qCtx := qCtxS
		ctx, cancel := makeDdlCtx(ctx, defaultParallelTimeout)
		defer cancel()
		if bounded && ctx.Err() != nil {
			return
		}
		err := f.secondary.Exec(ctx, qCtx)
		if err != nil {
			if !bounded {
				f.logger.Warn("secondary error", qCtx.InfoField(), zap.Error(err))
			}
			respChan <- result{}
			return
		}

		r := qCtx.R()
		// always standby is enabled. Wait until secondary resp is needed.
		if f.alwaysStandby && r != nil {
			select {
			case <-ctx.Done():
			case <-primDone:
			case <-primFailed: // only send secondary result when primary is failed.
			case <-timer.C: // or timed out.
			}
		}
		respChan <- makeResult(qCtx)
	}()

	for i := 0; i < 2; i++ {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case r := <-respChan:
			if bounded && ctx.Err() != nil {
				return context.Cause(ctx)
			}
			if r.response == nil { // One of goroutines finished but failed.
				continue
			}
			if bounded {
				// SetResponse extracts the upstream OPT. Restore it from
				// the selected branch, without replacing request state.
				if r.upstreamOpt != nil {
					r.response.Extra = append(r.response.Extra, r.upstreamOpt)
				}
				if opt := qCtx.RespOpt(); opt != nil && r.respOpt != nil {
					*opt = *r.respOpt
				}
			}
			qCtx.SetResponse(r.response)
			return nil
		}
	}

	// All goroutines finished but failed.
	return ErrFailed
}

func makeDdlCtx(ctx context.Context, timeout time.Duration) (context.Context, func()) {
	ddl, ok := ctx.Deadline()
	if !ok {
		ddl = time.Now().Add(timeout)
	}
	if query_context.IsBoundedWork(ctx) {
		return context.WithDeadline(ctx, ddl)
	}
	return context.WithDeadline(context.Background(), ddl)
}
