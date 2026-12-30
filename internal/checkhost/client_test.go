package checkhost

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type fixture func(*http.Request) *http.Response

func (f fixture) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }
func response(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

const discovery = `{"nodes":{
"ir1.node.check-host.net":{"asn":"AS11","ip":"192.0.2.1","location":["ir","Iran","Tehran"]},
"ir2.node.check-host.net":{"asn":"AS11","ip":"192.0.2.2","location":["ir","Iran","Tehran"]},
"ir3.node.check-host.net":{"asn":"AS12","ip":"192.0.2.3","location":["ir","Iran","Qom"]},
"ir4.node.check-host.net":{"asn":"AS13","ip":"192.0.2.4","location":["ir","Iran","Shiraz"]},
"de1.node.check-host.net":{"asn":"AS11","ip":"192.0.2.5","location":["de","Germany","Berlin"]},
"fr1.node.check-host.net":{"asn":"AS14","ip":"192.0.2.6","location":["fr","France","Paris"]},
"fr2.node.check-host.net":{"asn":"AS14","ip":"192.0.2.7","location":["fr","France","Paris"]},
"bad.node.check-host.net":{"ip":"invalid"},
"bad?secret":{"asn":"AS99","ip":"192.0.2.8","location":["ir","Iran","Tehran"]}
}}`
const accepted = `{"ok":1,"request_id":"abc123","permanent_link":"https://invalid.example/secret","nodes":{
"ir3.node.check-host.net":["ir","Iran","Qom","192.0.2.3","AS12"],
"ir4.node.check-host.net":["ir","Iran","Shiraz","192.0.2.4","AS13"],
"de1.node.check-host.net":["de","Germany","Berlin","192.0.2.5","AS11"],
"fr1.node.check-host.net":["fr","France","Paris","192.0.2.6","AS14"],
"ir1.node.check-host.net":["ir","Iran","Tehran","192.0.2.1","AS11"]
}}`

var target = netip.MustParseAddr("1.1.1.1")

func TestDiscoveryAndSnapshots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls int
		client := Client{transport: fixture(func(r *http.Request) *http.Response {
			calls++
			if r.Method != "GET" || r.URL.Scheme != "https" || r.URL.Host != "check-host.net" || r.Header.Get("Accept") != "application/json" {
				t.Fatal("unexpected transport")
			}
			switch r.URL.Path {
			case "/nodes/hosts":
				return response(200, discovery)
			case "/check-ping":
				q := r.URL.Query()
				if len(q) != 2 || q.Get("host") != "1.1.1.1" || !slices.Equal(q["node"], []string{"ir3.node.check-host.net", "ir4.node.check-host.net", "de1.node.check-host.net", "fr1.node.check-host.net"}) {
					t.Fatalf("selection %v", q)
				}
				return response(200, accepted)
			case "/check-result/abc123":
				if calls == 3 {
					return response(200, `{"ir3.node.check-host.net":[[["OK",0.02,"1.1.1.1"],["TIMEOUT",3],["MALFORMED",0.01],["OK",0.04]]],"ir4.node.check-host.net":null}`)
				}
				return response(200, `{"ir4.node.check-host.net":[[["TIMEOUT",3]]],"de1.node.check-host.net":[[["OK",0.01]]],"fr1.node.check-host.net":[[["OK",0.01]]],"ir1.node.check-host.net":[[["OK",1]]]}`)
			default:
				t.Fatal("unexpected request")
				return nil
			}
		})}
		m := client.Measure(t.Context(), "ping", target, 0)
		if calls != 4 || m.State != "complete" || len(m.Observations) != 4 {
			t.Fatalf("calls %d %+v", calls, m)
		}
		first := m.Observations[0]
		if first.Location.Country != "ir" || first.Location.ASN != 12 || first.Location.Group != "Qom" || first.Outcome != "mixed" || first.Reason != "ping_partial" || first.LatencyMS == nil || *first.LatencyMS != 30 || m.Observations[1].Outcome != "unconfirmed" {
			t.Fatalf("%+v", m)
		}
	})
}

func TestNoIranAndChangedAssignment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := Client{transport: fixture(func(r *http.Request) *http.Response {
			switch r.URL.Path {
			case "/nodes/hosts":
				return response(200, `{"nodes":{"de1.node.check-host.net":{"asn":"AS11","ip":"192.0.2.5","location":["de","Germany","Berlin"]},"fr1.node.check-host.net":{"asn":"AS14","ip":"192.0.2.6","location":["fr","France","Paris"]}}}`)
			case "/check-tcp":
				if r.URL.Query().Get("host") != "[2606:4700:4700::1111]:443" || len(r.URL.Query()["node"]) != 2 {
					t.Fatal("bad target or selection")
				}
				return response(200, strings.Replace(accepted, "AS14", "AS55", 1))
			default:
				return response(200, `{"de1.node.check-host.net":[{"address":"2606:4700:4700::1111","time":0.012}],"fr1.node.check-host.net":[{"error":"Connection refused"}]}`)
			}
		})}
		m := client.Measure(t.Context(), "tcp", netip.MustParseAddr("2606:4700:4700::1111"), 443)
		if m.State != "partial" || len(m.Observations) != 1 || m.Observations[0].Reason != "tcp_connected" || *m.Observations[0].LatencyMS != 12 {
			t.Fatalf("%+v", m)
		}
	})
}

func TestUnfinishedNodes(t *testing.T) {
	for _, state := range []string{"rate_limited", "timeout"} {
		t.Run(state, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				client := Client{transport: fixture(func(r *http.Request) *http.Response {
					calls++
					switch calls {
					case 1:
						return response(200, discovery)
					case 2:
						return response(200, accepted)
					case 3:
						return response(200, `{"ir3.node.check-host.net":[{"error":"Connection refused"}],"ir4.node.check-host.net":null}`)
					}
					if state == "timeout" {
						return response(200, "{}")
					}
					return response(429, "")
				})}
				start := time.Now()
				m := client.Measure(t.Context(), "tcp", target, 443)
				if time.Since(start) > budget || calls > 11 || (state == "rate_limited" && calls != 4) || m.State != state || len(m.Observations) != 4 || m.Observations[0].Outcome != "issue" || m.Observations[1].Reason != "no_result" {
					t.Fatalf("calls %d %+v", calls, m)
				}
			})
		})
	}
}

func TestRejectedRequestsAndResponses(t *testing.T) {
	c := Client{transport: fixture(func(*http.Request) *http.Response { t.Fatal("request issued"); return nil })}
	for _, tc := range []struct {
		method string
		ip     netip.Addr
		port   uint16
	}{
		{"tcp", target, 0}, {"ping", target, 22}, {"http", target, 80}, {"ping", netip.MustParseAddr("10.1.1.1"), 0},
		{"tcp", netip.MustParseAddr("::1"), 443}, {"ping", netip.Addr{}, 0},
	} {
		if got := c.Measure(t.Context(), tc.method, tc.ip, tc.port); got.State != "unavailable" {
			t.Fatal(got)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := c.Measure(ctx, "ping", target, 0); got.State != "interrupted" {
		t.Fatal(got)
	}
	for _, tc := range []struct {
		code        int
		body, state string
	}{
		{302, "", "unavailable"}, {429, "", "rate_limited"}, {504, "", "timeout"}, {500, "", "unavailable"},
		{200, `{"nodes":{}}`, "inconclusive"}, {200, strings.Repeat(" ", maxResponse) + discovery, "unavailable"},
		{200, discovery + "{}", "unavailable"}, {200, `{"nodes":{},"nodes":{}}`, "unavailable"},
	} {
		count := 0
		c.transport = fixture(func(*http.Request) *http.Response {
			count++
			out := response(tc.code, tc.body)
			out.Header.Set("Location", "https://other.example/")
			return out
		})
		if m := c.Measure(t.Context(), "ping", target, 0); m.State != tc.state || count != 1 {
			t.Fatalf("calls %d %+v", count, m)
		}
	}
	for _, body := range []string{strings.Replace(accepted, "abc123", "../other", 1), strings.Replace(accepted, `"ok":1`, `"ok":0`, 1), `{"ok":1,"request_id":"abc123","nodes":{}}`} {
		count := 0
		c.transport = fixture(func(*http.Request) *http.Response {
			count++
			if count == 1 {
				return response(200, discovery)
			}
			return response(200, body)
		})
		if m := c.Measure(t.Context(), "ping", target, 0); m.State != "unavailable" || count != 2 {
			t.Fatalf("calls %d %+v", count, m)
		}
	}
}

func TestDecode(t *testing.T) {
	for _, tc := range []struct{ method, raw, outcome, reason string }{
		{"tcp", `[{"error":"Connection refused"}]`, "issue", "tcp_refused"},
		{"tcp", `[{"error":"Connection timed out"}]`, "unconfirmed", "tcp_timeout"},
		{"tcp", `[{"error":"secret provider text"}]`, "unknown", "observer_error"},
		{"tcp", `[{"address":"1.1.1.1","time":0.01}]`, "observed", "tcp_connected"},
		{"tcp", `[{"address":"8.8.8.8","time":0.01}]`, "unknown", "invalid_result"},
		{"tcp", `[{"address":"1.1.1.1","time":-1}]`, "unknown", "invalid_result"},
		{"tcp", `[{"address":"1.1.1.1","time":0.01,"error":"Connection refused"}]`, "unknown", "invalid_result"},
		{"tcp", `[{}]`, "unknown", "invalid_result"},
		{"ping", `[[null]]`, "unknown", "observer_error"},
		{"ping", `[[["OK",0.01]]]`, "observed", "ping_reply"},
		{"ping", `[[["OK",null]]]`, "unknown", "invalid_result"},
		{"ping", `[[["OK",0.01,"8.8.8.8"]]]`, "unknown", "invalid_result"},
		{"ping", `[[["TIMEOUT",3]]]`, "unconfirmed", "ping_timeout"},
		{"ping", `[[["MALFORMED",0.01]]]`, "unknown", "observer_error"},
		{"ping", `[[["unknown",0.01]]]`, "unknown", "invalid_result"},
		{"ping", `[]`, "unknown", "invalid_result"},
	} {
		outcome, reason, ms := decode(tc.method, target, jsontext.Value(tc.raw), budget)
		if outcome != tc.outcome || reason != tc.reason || (ms != nil) != (outcome == "observed") {
			t.Errorf("%s %s: %s %s %v", tc.method, tc.raw, outcome, reason, ms)
		}
	}
}

func TestObserverErrorsAndProviderFailure(t *testing.T) {
	for _, tc := range []struct {
		code          int
		state, reason string
	}{{200, "inconclusive", "observer_error"}, {500, "unavailable", "no_result"}} {
		synctest.Test(t, func(t *testing.T) {
			client := Client{transport: fixture(func(r *http.Request) *http.Response {
				switch r.URL.Path {
				case "/nodes/hosts":
					return response(200, discovery)
				case "/check-ping":
					return response(200, accepted)
				default:
					return response(tc.code, `{"ir3.node.check-host.net":[[null]],"ir4.node.check-host.net":[[null]],"de1.node.check-host.net":[[null]],"fr1.node.check-host.net":[[null]]}`)
				}
			})}
			r := client.Measure(t.Context(), "ping", target, 0)
			if r.State != tc.state || len(r.Observations) != 4 {
				t.Fatal(r)
			}
			for _, o := range r.Observations {
				if o.Outcome != "unknown" || o.Reason != tc.reason {
					t.Fatal(o)
				}
			}
		})
	}
}

func TestProviderOptions(t *testing.T) {
	var catalog struct {
		Nodes map[string]jsontext.Value `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(discovery), &catalog); err != nil {
		t.Fatal(err)
	}
	for n, want := range map[int]int{0: 4, 1: 2, 3: 4, 100: 4} {
		if got := len(choose(catalog.Nodes, n)); got != want {
			t.Errorf("observers per region %d got %d want %d", n, got, want)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		target := netip.MustParseAddr("1.1.1.1")
		c := Client{ObserversPerRegion: 1, Timeout: 20 * time.Second, PollInterval: 12 * time.Second, transport: fixture(func(r *http.Request) *http.Response {
			switch r.URL.Path {
			case "/nodes/hosts":
				return response(200, discovery)
			case "/check-tcp":
				if len(r.URL.Query()["node"]) != 2 {
					t.Fatal("wrong observer count")
				}
				return response(200, accepted)
			case "/check-result/abc123":
				return response(200, `{"ir3.node.check-host.net":[{"address":"1.1.1.1","time":11}],"de1.node.check-host.net":[{"address":"1.1.1.1","time":11}]}`)
			}
			t.Fatal("unexpected request")
			return nil
		})}
		start := time.Now()
		got := c.Measure(t.Context(), "tcp", target, 443)
		if time.Since(start) != 12*time.Second || len(got.Observations) != 2 || got.State != "complete" || got.Observations[0].Outcome != "observed" {
			t.Fatalf("configured measurement: %+v", got)
		}
		c.ObserversPerRegion = 3
		c.transport = fixture(func(r *http.Request) *http.Response {
			switch r.URL.Path {
			case "/nodes/hosts":
				return response(200, discovery)
			case "/check-tcp":
				return response(200, accepted)
			default:
				return response(200, `{"ir3.node.check-host.net":[{"error":"Connection refused"}],"ir1.node.check-host.net":[{"error":"Connection refused"}],"ir4.node.check-host.net":[{"error":"Connection refused"}],"fr1.node.check-host.net":[{"error":"Connection refused"}]}`)
			}
		})
		if got := c.Measure(t.Context(), "tcp", target, 443); got.State != "partial" || len(got.Observations) != 4 {
			t.Fatalf("one region short: %+v", got)
		}
		c.ResponseBytes = 10
		if c.Measure(t.Context(), "ping", target, 0).State != "unavailable" {
			t.Fatal("ignored response envelope")
		}
		c.ResponseBytes = 0
		c.Timeout = time.Second
		if c.Measure(t.Context(), "tcp", target, 443).State != "timeout" {
			t.Fatal("ignored timeout")
		}
	})
}
