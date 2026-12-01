package protocol

import (
	"encoding/json"
	"testing"
)

func TestOptionalRuntimeOrder(t *testing.T) {
	for _, raw := range []string{`null`, `"future"`, `{}`, `{"series":"bad space","sequence":1}`, `{"series":"run","sequence":0}`, `{"series":"run","sequence":-1}`, `{"series":"run","sequence":"future"}`} {
		out := RuntimeOrder{Series: "previous", Sequence: 1}
		if err := json.Unmarshal([]byte(raw), &out); err != nil || out.Valid() || out != (RuntimeOrder{}) {
			t.Fatalf("optional order must remain unqualified: %s -> %+v %v", raw, out, err)
		}
	}
	var out RuntimeOrder
	if err := json.Unmarshal([]byte(`{"series":"run","sequence":18446744073709551615,"future":true}`), &out); err != nil || !out.Valid() || out.Sequence != ^uint64(0) {
		t.Fatal(out, err)
	}
}
