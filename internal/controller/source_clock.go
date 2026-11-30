package controller

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strconv"

	"github.com/AChWorks/nodrix/internal/evidence"
)

// This process-local, advisory clock binds causal observations to one
// Controller Store incarnation. No synchronized Agent wall clock,
// per-poll database row, persistent key, or new request is necessary.
// A restart or another Controller instance intentionally loses qualification,
// never the original observation, receipt, or management authority.
type sourceClock struct {
	key [sha256.Size]byte
	now func() (int64, bool)
}

func newSourceClock() *sourceClock {
	c := &sourceClock{now: evidence.BootTimeNS}
	if _, err := rand.Read(c.key[:]); err != nil {
		return nil
	}
	return c
}

const sourceStampSize = 8 + sha256.Size

// Validated IDs/digests and decimal sequences cannot contain NUL.
// Distinct domains prevent a poll anchor from serving as a receipt.
func (c *sourceClock) mac(prefix []byte, scope ...string) []byte {
	h := hmac.New(sha256.New, c.key[:])
	h.Write(prefix)
	for _, v := range scope {
		h.Write([]byte{0})
		h.Write([]byte(v))
	}
	return h.Sum(nil)
}

func (c *sourceClock) stamp(scope ...string) string {
	if c == nil {
		return ""
	}
	ns, ok := c.now()
	if !ok || ns < 0 {
		return ""
	}
	var raw [sourceStampSize]byte
	binary.BigEndian.PutUint64(raw[:8], uint64(ns))
	copy(raw[8:], c.mac(raw[:8], scope...))
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func (c *sourceClock) verify(token string, scope ...string) (int64, bool) {
	if c == nil || len(token) != base64.RawURLEncoding.EncodedLen(sourceStampSize) {
		return 0, false
	}
	var raw [sourceStampSize]byte
	n, err := base64.RawURLEncoding.Strict().Decode(raw[:], []byte(token))
	if err != nil || n != len(raw) || !hmac.Equal(raw[8:], c.mac(raw[:8], scope...)) {
		return 0, false
	}
	ns := int64(binary.BigEndian.Uint64(raw[:8]))
	return ns, ns >= 0
}

func pollClockScope(node, epoch string) []string {
	return []string{"nodrix-source-poll-v1", node, epoch}
}

func receiptClockScope(node, epoch, resource, stream string, seq int64, digest string) []string {
	return []string{"nodrix-source-receipt-v1", node, epoch, resource, stream, strconv.FormatInt(seq, 10), digest}
}
