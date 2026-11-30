package controller

import (
	"encoding/base64"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestSourceClockAuthenticScopeAndIncarnation(t *testing.T) {
	c := newSourceClock()
	if c == nil {
		t.Fatal("fixture clock unavailable")
	}
	ns := int64(42)
	c.now = func() (int64, bool) { return ns, true }
	scope := pollClockScope("node-a", "epoch-a")
	poll := c.stamp(scope...)
	if got, ok := c.verify(poll, scope...); !ok || got != ns {
		t.Fatal("valid poll", got, ok)
	}
	for _, foreign := range [][]string{
		pollClockScope("node-b", "epoch-a"),
		pollClockScope("node-a", "epoch-b"),
		receiptClockScope("node-a", "epoch-a", "node:resources", "stream", 1, protocol.Digest([]byte("sample"))),
	} {
		if _, ok := c.verify(poll, foreign...); ok {
			t.Fatal("foreign scope accepted", foreign)
		}
	}
	ns++
	r := receiptClockScope("node-a", "epoch-a", "node:resources", "stream", 1, protocol.Digest([]byte("sample")))
	receipt := c.stamp(r...)
	for i := 1; i < len(r); i++ {
		foreign := append([]string{}, r...)
		foreign[i] += "-other"
		if _, ok := c.verify(receipt, foreign...); ok {
			t.Fatal("receipt substitution", i)
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(receipt)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 1
	for _, invalid := range []string{"", "malformed", base64.RawURLEncoding.EncodeToString(raw), receipt + "="} {
		if _, ok := c.verify(invalid, r...); ok {
			t.Fatal("invalid proof qualified")
		}
	}
	reopened := newSourceClock()
	if _, ok := reopened.verify(receipt, r...); ok {
		t.Fatal("cross-incarnation qualification")
	}
	c.now = func() (int64, bool) { return 0, false }
	if c.stamp(scope...) != "" {
		t.Fatal("unavailable clock generated evidence")
	}
	var absent *sourceClock
	if absent.stamp(scope...) != "" {
		t.Fatal("missing clock generated evidence")
	}
	if _, ok := absent.verify(poll, scope...); ok {
		t.Fatal("missing clock verified evidence")
	}
}

func BenchmarkSourceClock(b *testing.B) {
	c := newSourceClock()
	scope := receiptClockScope("node-a", "epoch-a", "node:resources", "stream", 1, protocol.Digest([]byte("sample")))
	token := c.stamp(scope...)
	b.Run("first_admission_stamp", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if c.stamp(scope...) == "" {
				b.Fatal("clock unavailable")
			}
		}
	})
	b.Run("verify_exact_receipt", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, ok := c.verify(token, scope...); !ok {
				b.Fatal("invalid stamp")
			}
		}
	})
}
