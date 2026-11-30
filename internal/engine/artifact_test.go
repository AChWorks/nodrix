package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type artifactReadFunc func([]byte) (int, error)

func (f artifactReadFunc) Read(p []byte) (int, error) { return f(p) }

func TestArtifactVerificationCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := verifyBinary(ctx, "not-an-absolute-path", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled verification reached metadata validation: %v", err)
	}
	// The production call must return the context error before inspecting
	// or launching its configured executable or the kernel inventory.
	s := STL{Binary: "not-an-absolute-path", IP: "not-an-executable"}
	_, _, v := nativeEvidenceFixture(t, "gre", "")
	if _, err := s.Inspect(ctx, v); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled native inspect: %v", err)
	}
	if _, err := s.call(ctx, nil, "link", "status", v.Instance); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled status command: %v", err)
	}
	reads := 0
	r := artifactReadFunc(func([]byte) (int, error) {
		reads++
		return 0, io.EOF
	})
	if err := verifyArtifactDigest(ctx, r, protocol.Digest(nil)); !errors.Is(err, context.Canceled) || reads != 0 {
		t.Fatalf("pre-canceled hash read=%d err=%v", reads, err)
	}
}

func TestArtifactDigestIncrementalCancellation(t *testing.T) {
	for _, final := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		reads := 0
		raw := []byte("verified fixture chunk")
		first := []byte("first hashed chunk")
		r := artifactReadFunc(func(p []byte) (int, error) {
			reads++
			if reads == 1 {
				return copy(p, first), nil
			}
			if reads > 2 {
				t.Error("read continued after cancellation")
				return 0, io.EOF
			}
			n := copy(p, raw)
			cancel()
			if final {
				return n, io.EOF
			}
			return n, nil
		})
		// Even if the bytes read already match the digest, cancellation
		// during the final read cannot result in verified success.
		if err := verifyArtifactDigest(ctx, r, protocol.Digest(append(first, raw...))); !errors.Is(err, context.Canceled) || reads != 2 {
			t.Fatalf("final=%v reads=%d err=%v", final, reads, err)
		}
		cancel()
	}
	raw := bytes.Repeat([]byte("artifact"), 20000)
	if err := verifyArtifactDigest(context.Background(), bytes.NewReader(raw), protocol.Digest(raw)); err != nil {
		t.Fatal(err)
	}
	if err := verifyArtifactDigest(context.Background(), bytes.NewReader(raw), protocol.Digest(nil)); err == nil {
		t.Fatal("digest mismatch accepted")
	}
}
