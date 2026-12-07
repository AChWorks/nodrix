package deployment

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os/user"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

// Use only standard local recovery environment inputs when switching
// account. Configured DB profiles and native libpq environment continue
// to work; unrelated worker credentials are not inherited by the child.
func recoveryChildEnvironment(env []string, account *user.User) []string {
	out := []string{"HOME=" + account.HomeDir, "USER=" + account.Username, "LOGNAME=" + account.Username}
	for _, v := range env {
		k, _, ok := strings.Cut(v, "=")
		if ok && (k == "PATH" || k == "LANG" || k == "TZ" || strings.HasPrefix(k, "LC_") || strings.HasPrefix(k, "PG")) {
			out = append(out, v)
		}
	}
	return out
}

// ErrLocalReadinessDenied is the existing local authorization boundary,
// not a service failure or permission to bypass the selected grant.
var ErrLocalReadinessDenied = errors.New("local management readiness request denied")

// Every successful HTTP response comes from the selected kernel peer.
// A stale or unrelated socket returning plausible JSON cannot qualify a
// new service. Client authentication remains the existing local policy.
func selectedPeerGET(ctx context.Context, socket, path string, pid int, uid, gid uint32, out any) error {
	if pid <= 0 {
		return applicationError("readiness", "validation", "selected positive main PID required")
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "unix", socket)
		if err != nil {
			return nil, err
		}
		fail := func(err error) (net.Conn, error) { c.Close(); return nil, err }
		uc, ok := c.(*net.UnixConn)
		if !ok {
			return fail(applicationError("readiness", "integrity", "selected local connection is not a Unix socket"))
		}
		raw, err := uc.SyscallConn()
		if err != nil {
			return fail(err)
		}
		var cred *unix.Ucred
		var ce error
		err = raw.Control(func(fd uintptr) { cred, ce = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
		if err != nil || ce != nil {
			return fail(errors.Join(err, ce))
		}
		if cred == nil || int(cred.Pid) != pid || cred.Uid != uid || cred.Gid != gid {
			return fail(applicationError("readiness", "conflict", "local management socket belongs to a different process or account"))
		}
		return c, nil
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://nodrix"+path, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return diagnostic.Wrap("deployment.application_readiness_transport", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return diagnostic.WithDetail("deployment.application_readiness", "authorization", "existing local management grant denied readiness observation", ErrLocalReadinessDenied)
	}
	if resp.StatusCode != http.StatusOK {
		// Never treat a missing endpoint or redirect as readiness.
		return applicationError("readiness", "unavailable", "selected local management request was not successful")
	}
	d := json.NewDecoder(resp.Body)
	if err = d.Decode(out); err != nil {
		return diagnostic.Wrap("deployment.application_readiness_decode", err)
	}
	var extra json.RawMessage
	if err = d.Decode(&extra); err != io.EOF {
		return applicationError("readiness", "integrity", "invalid local management response")
	}
	return ctx.Err()
}

func (a applicationPreparation) observeReady(ctx context.Context, pid int) error {
	ctx, cancel := context.WithTimeout(ctx, a.requestTimeout)
	defer cancel()
	if a.role == ControllerRole {
		var out struct {
			Epoch     string            `json:"epoch"`
			AsOf      time.Time         `json:"as_of"`
			Nodes     []json.RawMessage `json:"nodes"`
			Resources []json.RawMessage `json:"resources"`
			Jobs      []json.RawMessage `json:"jobs"`
		}
		if err := selectedPeerGET(ctx, a.config.Socket, "/v1/overview", pid, a.uid, a.gid, &out); err != nil {
			return err
		}
		if out.Epoch != a.config.Epoch || out.AsOf.IsZero() || out.Nodes == nil || out.Resources == nil || out.Jobs == nil {
			return applicationError("readiness", "conflict", "selected Controller management snapshot identity unavailable")
		}
	} else {
		var out struct {
			Node       string    `json:"node"`
			Epoch      string    `json:"epoch"`
			Resource   string    `json:"resource"`
			State      string    `json:"state"`
			ObservedAt time.Time `json:"observed_at"`
			Configured []string  `json:"configured_adapters"`
		}
		if err := selectedPeerGET(ctx, a.config.Socket, "/v1/capabilities", pid, a.uid, a.gid, &out); err != nil {
			return err
		}
		if out.Node != a.config.Node || out.Epoch != a.config.Epoch || out.Resource != protocol.TelemetryCapabilityResource ||
			(out.State != "complete" && out.State != "partial") || out.Configured == nil || out.ObservedAt.IsZero() {
			return applicationError("readiness", "conflict", "selected Agent local management identity unavailable")
		}
		// Partial optional engine discovery is not a failed Agent. Remote
		// reconnect and data-plane availability are separate evidence.
	}
	return nil
}

func (a applicationPreparation) ready(ctx context.Context, pid int) error {
	// Preserve the configuration binding through readiness, including
	// retries after the original worker lost its response.
	if err := a.checkConfigIdentity(ctx); err != nil {
		return err
	}
	if a.selection.ReadinessTimeout == 0 {
		return a.observeReady(ctx, pid)
	}
	ctx, cancel := context.WithTimeout(ctx, a.selection.ReadinessTimeout)
	defer cancel()
	for {
		err := a.observeReady(ctx, pid)
		if err == nil || errors.Is(err, ErrLocalReadinessDenied) {
			return err
		}
		// Short observation cadence only within the caller's explicit
		// readiness budget; no automatic restart or change of health policy.
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}
