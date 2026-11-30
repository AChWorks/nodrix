//go:build linux

package localapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func TestDecodePreservesBodyReadCauses(t *testing.T) {
	// Split input so the first valid document is decoded before the
	// trailing bytes cross the actual existing MaxBytesReader envelope.
	for _, tc := range []struct {
		name  string
		input io.Reader
		limit int64
	}{
		{"initial", strings.NewReader("{\"value\":\"long valid document\"}"), 8},
		{"trailing", io.MultiReader(strings.NewReader("{} "), strings.NewReader("         ")), 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", tc.input)
			r.Body = http.MaxBytesReader(httptest.NewRecorder(), r.Body, tc.limit)
			var out map[string]any
			err := Decode(r, &out)
			var max *http.MaxBytesError
			if !errors.As(err, &max) || max.Limit != tc.limit {
				t.Fatalf("lost envelope cause: %v", err)
			}
		})
	}
	for _, want := range []error{context.Canceled, context.DeadlineExceeded, io.ErrClosedPipe, errors.New("private_fixture_read_error")} {
		r := httptest.NewRequest(http.MethodPost, "/", io.MultiReader(strings.NewReader("{} "), failingReader{want}))
		var out map[string]any
		if err := Decode(r, &out); !errors.Is(err, want) {
			t.Fatalf("lost trailing read cause %T: %v", want, err)
		}
	}
}

// A reader may return bytes and a non-EOF error in one call, then EOF.
// The decoder can otherwise silently accept a complete JSON document.
type lastReadFailure struct {
	data  *strings.Reader
	cause error
}

func (r lastReadFailure) Read(p []byte) (int, error) {
	n, err := r.data.Read(p)
	if n > 0 && r.data.Len() == 0 {
		return n, r.cause
	}
	return n, err
}

func TestDecodeCompleteDocumentReadFailure(t *testing.T) {
	cause := errors.New("private_fixture_final_read")
	for _, body := range []io.Reader{
		lastReadFailure{strings.NewReader("{}"), cause},
		io.MultiReader(strings.NewReader("{} "), lastReadFailure{strings.NewReader(" "), cause}),
	} {
		var out map[string]any
		if err := Decode(httptest.NewRequest(http.MethodPost, "/", body), &out); !errors.Is(err, cause) {
			t.Fatalf("discarded read error accompanying valid bytes: %v", err)
		}
	}
}

func TestDecodeSingleDocumentBoundaries(t *testing.T) {
	for _, body := range []string{"{}", "{}  ", `{"value":1}`} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Body = http.MaxBytesReader(httptest.NewRecorder(), r.Body, int64(len(body)))
		var out map[string]any
		if err := Decode(r, &out); err != nil {
			t.Fatalf("valid exact-boundary document rejected: %v", err)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{} {}"))
	var out map[string]any
	if err := Decode(r, &out); !errors.Is(err, ErrMultipleDocuments) {
		t.Fatal("second valid document not distinguished", err)
	}
}
