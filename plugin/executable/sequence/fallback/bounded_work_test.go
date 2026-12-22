package fallback

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

func TestBoundedFallbackJoinsLoser(t *testing.T) {
	for _, winnerPrimary := range []bool{true, false} {
		name := "secondary"
		if winnerPrimary {
			name = "primary"
		}
		t.Run(name, func(t *testing.T) {
			slowStarted, slowStopped := make(chan struct{}), make(chan struct{})
			slow := sequence.ExecutableFunc(func(ctx context.Context, q *query_context.Context) error {
				defer close(slowStopped)
				if !query_context.IsBoundedWork(ctx) {
					return errors.New("missing marker")
				}
				close(slowStarted)
				<-ctx.Done()
				return ctx.Err()
			})
			fast := sequence.ExecutableFunc(func(ctx context.Context, q *query_context.Context) error {
				if !query_context.IsBoundedWork(ctx) {
					return errors.New("missing marker")
				}
				select {
				case <-slowStarted:
				case <-ctx.Done():
					return ctx.Err()
				}
				q.SetResponse(new(dns.Msg).SetReply(q.Q()))
				return nil
			})
			f := fallback{logger: zap.NewNop(), primary: slow, secondary: fast, fastFallbackDuration: time.Millisecond, alwaysStandby: true}
			if winnerPrimary {
				f.primary, f.secondary = fast, slow
			}
			ctx, cancel := context.WithTimeout(query_context.WithBoundedWork(context.Background()), time.Second)
			defer cancel()
			q := query_context.NewContext(new(dns.Msg).SetQuestion("example.", dns.TypeA))
			if err := f.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
			if q.R() == nil {
				t.Fatal("no selected response")
			}
			select {
			case <-slowStopped:
			default:
				t.Fatal("losing branch survived worker return")
			}
		})
	}
}

func TestBoundedFallbackCancellationJoins(t *testing.T) {
	started := make(chan struct{}, 2)
	stopped := make(chan struct{}, 2)
	slow := sequence.ExecutableFunc(func(ctx context.Context, q *query_context.Context) error {
		started <- struct{}{}
		<-ctx.Done()
		stopped <- struct{}{}
		return ctx.Err()
	})
	f := fallback{logger: zap.NewNop(), primary: slow, secondary: slow, fastFallbackDuration: time.Hour, alwaysStandby: true}
	ctx, cancel := context.WithTimeout(query_context.WithBoundedWork(context.Background()), time.Second)
	defer cancel()
	errChan := make(chan error, 1)
	go func() {
		errChan <- f.Exec(ctx, query_context.NewContext(new(dns.Msg).SetQuestion("example.", dns.TypeA)))
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("branches not started")
		}
	}
	cancel()
	if err := <-errChan; !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v", err)
	}
	if len(stopped) != 2 {
		t.Fatalf("only %d of 2 branches stopped", len(stopped))
	}
}

func TestBoundedFallbackKeepsOnlySelectedResponseOPT(t *testing.T) {
	for _, primaryWins := range []bool{true, false} {
		name := "secondary"
		if primaryWins {
			name = "primary"
		}
		t.Run(name, func(t *testing.T) {
			loserStarted := make(chan struct{})
			var winnerCtx *query_context.Context
			loser := sequence.ExecutableFunc(func(ctx context.Context, q *query_context.Context) error {
				q.RespOpt().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: 23, ExtraText: "loser"}}
				q.Q().Question[0].Name = "loser."
				close(loserStarted)
				<-ctx.Done()
				return ctx.Err()
			})
			winner := sequence.ExecutableFunc(func(ctx context.Context, q *query_context.Context) error {
				select {
				case <-loserStarted:
				case <-ctx.Done():
					return ctx.Err()
				}
				winnerCtx = q
				r := new(dns.Msg).SetReply(q.Q())
				r.SetEdns0(1400, true)
				r.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: 3, ExtraText: "upstream winner"}}
				q.SetResponse(r)
				q.RespOpt().SetUDPSize(1400)
				q.RespOpt().SetZ(0x20)
				q.RespOpt().SetDo()
				q.RespOpt().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: 3, ExtraText: "response winner"}}
				q.Q().Question[0].Name = "winner."
				return nil
			})
			f := fallback{logger: zap.NewNop(), primary: loser, secondary: winner, fastFallbackDuration: time.Millisecond, alwaysStandby: true}
			if primaryWins {
				f.primary, f.secondary = winner, loser
			}
			qMsg := new(dns.Msg).SetQuestion("example.", dns.TypeA)
			qMsg.SetEdns0(1232, true)
			q := query_context.NewContext(qMsg)
			ctx, cancel := context.WithTimeout(query_context.WithBoundedWork(context.Background()), time.Second)
			defer cancel()
			if err := f.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
			if q.Q().Question[0].Name != "example." || q.ClientOpt().UDPSize() != 1232 || !q.ClientOpt().Do() {
				t.Fatal("request state changed")
			}
			if q.UpstreamOpt() == nil || q.UpstreamOpt().Option[0].(*dns.EDNS0_EDE).ExtraText != "upstream winner" {
				t.Fatal("lost selected upstream OPT")
			}
			if q.RespOpt().Option[0].(*dns.EDNS0_EDE).ExtraText != "response winner" || q.RespOpt().UDPSize() != 1400 || q.RespOpt().Z() != 0x20 || !q.RespOpt().Do() {
				t.Fatal("lost selected client response OPT")
			}
			q.RespOpt().Option[0].(*dns.EDNS0_EDE).ExtraText = "changed"
			q.UpstreamOpt().Option[0].(*dns.EDNS0_EDE).ExtraText = "changed"
			if winnerCtx.RespOpt().Option[0].(*dns.EDNS0_EDE).ExtraText != "response winner" || winnerCtx.UpstreamOpt().Option[0].(*dns.EDNS0_EDE).ExtraText != "upstream winner" {
				t.Fatal("OPT ownership shared")
			}
		})
	}
}
