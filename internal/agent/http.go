package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type Grant struct {
	UID       uint32   `json:"uid"`
	Resources []string `json:"resources"`
	Actions   []string `json:"actions"`
}
type Policy struct{ File string }

var ErrLocalDenied = errors.New("local peer grant does not permit resource/action")

func (p Policy) Allows(uid uint32, resource, action string) error {
	if uid == 0 {
		return nil
	}
	if p.File == "" {
		return ErrLocalDenied
	}
	st, e := os.Lstat(p.File)
	if e != nil {
		return ErrLocalDenied
	}
	if !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
		return ErrLocalDenied
	}
	raw, e := os.ReadFile(p.File)
	if e != nil {
		return ErrLocalDenied
	}
	var grants []Grant
	if e = json.Unmarshal(raw, &grants); e != nil {
		return ErrLocalDenied
	}
	for _, g := range grants {
		if g.UID != uid {
			continue
		}
		a, r := false, false
		for _, v := range g.Resources {
			if v == resource || v == "*" {
				r = true
			}
		}
		for _, v := range g.Actions {
			if v == action || v == "*" {
				a = true
			}
		}
		if a && r {
			return nil
		}
	}
	return ErrLocalDenied
}
func (j *Journal) Local(policy Policy, effect time.Duration, configured *ReachabilitySelection) http.Handler {
	probes := configured.clone()
	m := http.NewServeMux()
	j.registerHandoffLocal(m, policy, effect)
	m.HandleFunc("POST /v1/probes/{id}/measure", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !protocol.ValidID(id) || r.URL.RawQuery != "" {
			localapi.Error(w, 400, errors.New("invalid probe selection"))
			return
		}
		uid, ok := localapi.UID(r.Context())
		if !ok || policy.Allows(uid, protocol.TelemetryProbePrefix+id, "inspect") != nil {
			localapi.Error(w, 403, ErrLocalDenied)
			return
		}
		spec, ok := probes.find(id)
		var identity probeRunIdentity
		var ping string
		if probes != nil {
			ping = probes.PingBinary
		}
		if cfg := j.probeControl.Load(); cfg != nil {
			v, err := j.readProbeConfiguration(r.Context(), id)
			if err != nil {
				localapi.Error(w, 503, errors.New("probe definition read unavailable"))
				return
			}
			ok = v.Effective != nil
			if ok {
				spec = v.Effective.Spec.Clone()
				identity = probeConfigurationIdentity(v)
			}
			ping = ""
			if cfg.selection != nil {
				ping = cfg.selection.PingBinary
			}
		}
		if !ok {
			localapi.Error(w, 404, errors.New("probe definition unavailable"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), effect)
		defer cancel()
		report := captureProbe(ctx, j.node, j.epoch, spec, ping)
		report.ConfigurationRevision, report.ConfigurationOrigin = identity.revision, identity.origin
		if err := report.ValidateReport(); err != nil {
			localapi.Error(w, 422, errors.New("probe evidence invalid"))
			return
		}
		// Direct local result is not a scheduled publication or stored
		// Controller observation; no effect receipt or desired state changes.
		localapi.JSON(w, 200, report)
	})
	m.HandleFunc("GET /v1/probes/{id}/definition", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !protocol.ValidID(id) || r.URL.RawQuery != "" {
			localapi.Error(w, 400, errors.New("invalid probe selection"))
			return
		}
		uid, ok := localapi.UID(r.Context())
		if !ok || policy.Allows(uid, protocol.TelemetryProbePrefix+id, "inspect") != nil {
			localapi.Error(w, 403, ErrLocalDenied)
			return
		}
		v, err := j.readProbeConfiguration(r.Context(), id)
		if err != nil {
			localapi.Error(w, 503, errors.New("probe configuration read unavailable"))
			return
		}
		localapi.JSON(w, 200, v)
	})
	m.HandleFunc("GET /v1/capabilities", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			localapi.Error(w, 400, errors.New("invalid capability query"))
			return
		}
		uid, ok := localapi.UID(r.Context())
		if !ok || policy.Allows(uid, protocol.TelemetryCapabilityResource, "inspect") != nil {
			localapi.Error(w, 403, ErrLocalDenied)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), effect)
		defer cancel()
		report, _ := j.ObserveCapabilities(ctx)
		if err := report.ValidateReport(); err != nil {
			localapi.Error(w, 422, errors.New("capability read incomplete"))
			return
		}
		// Partial traversal is explicit evidence, not a successful full report.
		localapi.JSON(w, 200, report)
	})
	operation := func(selected bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var c protocol.Command
			if e := localapi.Decode(r, &c); e != nil {
				localapi.Error(w, 400, errors.New("invalid operation JSON"))
				return
			}
			uid, ok := localapi.UID(r.Context())
			if !ok {
				localapi.Error(w, 403, ErrLocalDenied)
				return
			}
			expectedNode, expectedEpoch := c.Node, c.Epoch
			if c.Version > protocol.Version && c.WireVersion() != c.Version {
				localapi.Error(w, 400, errors.New("incomplete versioned resource command"))
				return
			}
			c.Version, c.Node, c.Epoch, c.Actor = c.WireVersion(), j.node, j.epoch, localapi.Actor(r.Context())
			c.WriterGeneration = ""
			auth := func(c protocol.Command) error { return policy.Allows(uid, c.Resource.Key(), c.Action) }
			if e := auth(c); e != nil {
				localapi.Error(w, 403, e)
				return
			}
			// New exact-selection consumers may bind the chosen local
			// socket to a node/epoch before any durable operation. Keep
			// the original socket-authoritative endpoint unchanged.
			if selected && (expectedNode != j.node || expectedEpoch != j.epoch) {
				localapi.Error(w, 409, errors.New("selected Agent identity differs; no operation admitted"))
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), effect)
			defer cancel()
			receipt, e := j.Execute(ctx, c, "local", auth)
			if e != nil {
				if errors.Is(e, ErrLocalDenied) {
					localapi.Error(w, 403, e)
				} else {
					localapi.Error(w, 409, errors.New("operation not admitted; inspect journal identity/claims"))
				}
				return
			}
			localapi.JSON(w, 200, receipt)
		}
	}
	m.HandleFunc("POST /v1/operations", operation(false))
	m.HandleFunc("POST /v1/operations/selected", operation(true))
	m.HandleFunc("GET /v1/resources", func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Query().Get("key")
		if !strings.Contains(key, ":") {
			localapi.Error(w, 400, errors.New("resource key required"))
			return
		}
		uid, ok := localapi.UID(r.Context())
		if !ok || policy.Allows(uid, key, "inspect") != nil {
			localapi.Error(w, 403, ErrLocalDenied)
			return
		}
		v, e := j.Status(r.Context(), key)
		if e != nil {
			localapi.Error(w, 404, errors.New("unknown resource or journal unavailable"))
			return
		}
		localapi.JSON(w, 200, v)
	})
	return m
}
