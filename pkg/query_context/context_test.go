package query_context

import (
	"testing"

	"github.com/miekg/dns"
)

var privateStateTestKey = RegKey()

func TestHasPrivateState(t *testing.T) {
	ctx := NewContext(new(dns.Msg).SetQuestion("example.org.", dns.TypeA))
	if ctx.HasPrivateState() {
		t.Fatal("new context should have no private state")
	}
	ctx.StoreValue(privateStateTestKey, nil)
	if !ctx.HasPrivateState() {
		t.Fatal("stored nil value is private state")
	}
	ctx.SetMark(1)
	ctx.DeleteValue(privateStateTestKey)
	if !ctx.HasPrivateState() {
		t.Fatal("a mark alone is private state")
	}
	ctx.DeleteMark(1)
	if ctx.HasPrivateState() {
		t.Fatal("empty allocated maps are not private state")
	}
}
