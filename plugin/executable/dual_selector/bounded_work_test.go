package dual_selector

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

func TestBoundedSelectorJoinsLoser(t *testing.T) {
	for _, preferredFast := range []bool{true, false} {
		name := "slow preferred"
		if preferredFast {
			name = "fast preferred"
		}
		t.Run(name, func(t *testing.T) {
			s := NewPreferIpv4(sequence.NewBQ(coremain.NewTestMosdnsWithPlugins(nil), zap.NewNop()))
			defer s.Close()
			slowStarted, slowStopped := make(chan struct{}), make(chan struct{})
			exec := sequence.ExecutableFunc(func(ctx context.Context, q *query_context.Context) error {
				if !query_context.IsBoundedWork(ctx) {
					return errors.New("missing marker")
				}
				qt := q.Q().Question[0].Qtype
				if (qt == dns.TypeA) != preferredFast {
					defer close(slowStopped)
					close(slowStarted)
					<-ctx.Done()
					return ctx.Err()
				}
				select {
				case <-slowStarted:
				case <-ctx.Done():
					return ctx.Err()
				}
				m := new(dns.Msg).SetReply(q.Q())
				h := dns.RR_Header{Name: q.Q().Question[0].Name, Rrtype: qt, Class: dns.ClassINET, Ttl: 120}
				if qt == dns.TypeA {
					m.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4(1, 2, 3, 4)}}
				} else {
					m.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.ParseIP("2001:db8::1")}}
				}
				q.SetResponse(m)
				return nil
			})
			ctx, cancel := context.WithTimeout(query_context.WithBoundedWork(context.Background()), 2*time.Second)
			defer cancel()
			q := query_context.NewContext(new(dns.Msg).SetQuestion("example.", dns.TypeAAAA))
			cw := sequence.NewChainWalker([]*sequence.ChainNode{{E: exec}}, nil)
			if err := s.Exec(ctx, q, cw); err != nil {
				t.Fatal(err)
			}
			select {
			case <-slowStopped:
			default:
				t.Fatal("losing branch survived worker return")
			}
			if msgAnsHasRR(q.R(), dns.TypeAAAA) == preferredFast {
				t.Fatalf("wrong selection: %v", q.R())
			}
		})
	}
}

func TestBoundedSelectorPreservesOriginalResponseOPT(t *testing.T) {
	s := NewPreferIpv4(sequence.NewBQ(coremain.NewTestMosdnsWithPlugins(nil), zap.NewNop()))
	defer s.Close()
	var winnerCtx *query_context.Context
	exec := sequence.ExecutableFunc(func(ctx context.Context, q *query_context.Context) error {
		r := new(dns.Msg).SetReply(q.Q())
		r.SetEdns0(1400, true)
		if q.Q().Question[0].Qtype == dns.TypeA {
			r.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{ExtraText: "reference"}}
			q.RespOpt().Option = []dns.EDNS0{&dns.EDNS0_EDE{ExtraText: "reference response"}}
		} else {
			winnerCtx = q
			r.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::1")}}
			r.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{ExtraText: "chosen upstream"}}
			q.RespOpt().SetUDPSize(1400)
			q.RespOpt().SetDo()
			q.RespOpt().Option = []dns.EDNS0{&dns.EDNS0_EDE{ExtraText: "chosen response"}}
			q.Q().Question[0].Name = "changed."
		}
		q.SetResponse(r)
		return nil
	})
	msg := new(dns.Msg).SetQuestion("example.", dns.TypeAAAA)
	msg.SetEdns0(1232, true)
	q := query_context.NewContext(msg)
	ctx, cancel := context.WithTimeout(query_context.WithBoundedWork(context.Background()), time.Second)
	defer cancel()
	cw := sequence.NewChainWalker([]*sequence.ChainNode{{E: exec}}, nil)
	if err := s.Exec(ctx, q, cw); err != nil {
		t.Fatal(err)
	}
	if q.Q().Question[0].Name != "example." || q.ClientOpt().UDPSize() != 1232 || !q.ClientOpt().Do() {
		t.Fatal("request metadata changed")
	}
	if q.UpstreamOpt() == nil || q.UpstreamOpt().Option[0].(*dns.EDNS0_EDE).ExtraText != "chosen upstream" {
		t.Fatal("lost upstream OPT")
	}
	if q.RespOpt().Option[0].(*dns.EDNS0_EDE).ExtraText != "chosen response" || q.RespOpt().UDPSize() != 1400 || !q.RespOpt().Do() {
		t.Fatal("lost response OPT")
	}
	q.UpstreamOpt().Option[0].(*dns.EDNS0_EDE).ExtraText = "changed"
	q.RespOpt().Option[0].(*dns.EDNS0_EDE).ExtraText = "changed"
	if winnerCtx.UpstreamOpt().Option[0].(*dns.EDNS0_EDE).ExtraText != "chosen upstream" || winnerCtx.RespOpt().Option[0].(*dns.EDNS0_EDE).ExtraText != "chosen response" {
		t.Fatal("shared OPT")
	}
}
