package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"reflect"
	"strconv"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Configuration-only preparation is private to the existing snapshot
// mechanism. No provisioner read, process change, public action or claim
// admission occurs here. The caller owns the same exact resource lock,
// selected local artifact and lifecycle as the certificate replacement.
// Other changes (including material or role transitions) have their own
// native preparation requirements; this is not a general edit policy.
func prepareNativeConfigurationReplacement(from, to protocol.Resource, source, target nativeInstanceIdentity, dir string, uid uint32, layout nativeFileLayout, operation string) (nativeSnapshotReplacement, []byte, error) {
	var empty nativeSnapshotReplacement
	if from.Validate() != nil || to.Validate() != nil || from.Key() != to.Key() || !filepath.IsAbs(dir) {
		return empty, nil, errors.New("select exact same-instance native configuration")
	}
	before, err := json.Marshal(from)
	if err != nil {
		return empty, nil, err
	}
	after, err := json.Marshal(to)
	if err != nil {
		return empty, nil, err
	}
	if source.Resource != from.Key() || target.Resource != to.Key() ||
		source.Spec != protocol.Digest(before) || target.Spec != protocol.Digest(after) {
		return empty, nil, ErrForeign
	}
	m, err := readNativeInstance(source, dir, uid, layout)
	if err != nil || m == nil {
		return empty, nil, errors.Join(ErrForeign, err)
	}
	raw, err := readNativeOwnedFile(filepath.Join(dir, layout.Config), false, uid, layout.Group)
	if err != nil || protocol.Digest(raw) != m.Config {
		clear(raw)
		return empty, nil, errors.Join(ErrForeign, err)
	}
	defer clear(raw)
	var next []byte
	switch from.Engine {
	case "backhaul":
		var group uint32
		if layout.Group != nil {
			group = *layout.Group
		}
		if !reflect.DeepEqual(layout, backhaulLayout(from, group)) || !reflect.DeepEqual(layout, backhaulLayout(to, group)) {
			return empty, nil, errors.New("configuration edit needs a separate native layout transition")
		}
		next, err = renderRetainedBackhaulConfiguration(from, to, dir, raw)
	case "frp":
		if layout.Group == nil {
			return empty, nil, ErrForeign
		}
		next, err = renderRetainedFRPConfiguration(from, to, dir, raw, layout)
	default:
		return empty, nil, errors.New("no native configuration renderer for selected resource")
	}
	if err != nil {
		clear(next)
		return empty, nil, err
	}
	p, err := prepareNativeSnapshotReplacement(source, target, dir, uid, layout, operation, map[string][]byte{layout.Config: next})
	if err != nil || !reflect.DeepEqual(p.Before.Marker, *m) {
		clear(next)
		return empty, nil, errors.Join(ErrForeign, err)
	}
	return p, next, nil
}

// Backhaul embeds its credential in the generated TOML. Recover it only
// from the canonical, ownership-verified old snapshot, never by looking
// up a mutable credential reference or accepting arbitrary native text.
// Compare the entire old rendering before producing the target.
func renderRetainedBackhaulConfiguration(from, to protocol.Resource, dir string, raw []byte) ([]byte, error) {
	if from.Backhaul == nil || to.Backhaul == nil ||
		from.Backhaul.Credential != to.Backhaul.Credential ||
		!reflect.DeepEqual(from.Backhaul.TLS, to.Backhaul.TLS) {
		return nil, errors.New("configuration-only preparation requires unchanged material selection")
	}
	lines := bytes.SplitN(raw, []byte("\n"), 4)
	if len(lines) != 4 {
		return nil, ErrForeign
	}
	q, ok := bytes.CutPrefix(lines[2], []byte("token = "))
	if !ok {
		return nil, ErrForeign
	}
	token, err := strconv.Unquote(string(q))
	if err != nil {
		return nil, ErrForeign
	}
	old, err := renderBackhaul(from, token, dir)
	defer clear(old)
	if err != nil || !bytes.Equal(old, raw) {
		return nil, ErrForeign
	}
	return renderBackhaul(to, token, dir)
}

// FRP normally references protected local snapshots. Its native admin
// listener is the one inline credential exception. Reuse the canonical
// rendering/materialization code and retain the previous credential pair.
// Preserve historical materialized false when an unrelated client edit
// leaves its previously omitted login_fail_exit unchanged.
func renderRetainedFRPConfiguration(from, to protocol.Resource, dir string, raw []byte, layout nativeFileLayout) ([]byte, error) {
	a, err := frpDefinition(from)
	if err != nil {
		return nil, err
	}
	b, err := frpDefinition(to)
	if err != nil {
		return nil, err
	}
	if (a.Server == nil) != (b.Server == nil) {
		return nil, errors.New("FRP role transition needs its selected native runtime")
	}
	old, refs, err := a.render(dir)
	if err != nil {
		return nil, err
	}
	next, nextRefs, err := b.render(dir)
	if err != nil {
		return nil, err
	}
	if !maps.Equal(refs, nextRefs) || !reflect.DeepEqual(layout, frpLayout(refs, *layout.Group)) {
		return nil, errors.New("configuration-only preparation requires unchanged material selection")
	}
	if refs[frpRegistrationCredentialRef] != "" {
		var actual frpServerConfig
		if json.Unmarshal(raw, &actual) != nil || actual.WebServer == nil {
			return nil, ErrForeign
		}
		c := frpWebCredentials{User: actual.WebServer.User, Password: actual.WebServer.Password}
		if !c.valid() {
			return nil, ErrForeign
		}
		credentials, err := json.Marshal(c)
		if err != nil {
			return nil, ErrForeign
		}
		defer clear(credentials)
		materialized, err := materializeFRPRegistration(old, credentials)
		defer clear(materialized)
		if err != nil || !bytes.Equal(materialized, raw) {
			return nil, ErrForeign
		}
		return materializeFRPRegistration(next, credentials)
	}
	if bytes.Equal(old, raw) {
		return next, nil
	}
	if a.Client == nil || !matchesRetainedFRPClientDefault(old, protocol.Digest(raw)) {
		return nil, ErrForeign
	}
	var target frpClientConfig
	if json.Unmarshal(next, &target) != nil {
		return nil, ErrForeign
	}
	if target.LoginFailExit == nil {
		retry := false
		target.LoginFailExit = &retry
		return renderFRPClient(target)
	}
	return next, nil
}
