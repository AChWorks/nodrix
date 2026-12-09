package agent

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type protectedRemovalFixture struct{ fakeEngine }

func (a *protectedRemovalFixture) Inspect(ctx context.Context, v protocol.Resource) (engine.Observation, error) {
	o, e := a.fakeEngine.Inspect(ctx, v)
	o.Owned = o.Present
	if !o.Present && v.Link.IsProtectedSTL() {
		o.Detail = "native removal receipt retained; protected credential retirement is not established by this readback"
	}
	return o, e
}
func (a *protectedRemovalFixture) Remove(ctx context.Context, v protocol.Resource) error {
	if e := a.fakeEngine.Remove(ctx, v); e != nil {
		return e
	}
	return errors.New("native removal committed; protected cleanup reply failed")
}
func TestProtectedRemovalReconcilePreservesCleanupScope(t *testing.T) {
	ctx := context.Background()
	a := &protectedRemovalFixture{fakeEngine{state: map[string]bool{}}}
	j := open(t, filepath.Join(t.TempDir(), "journal.db"), a)
	defer j.Close()
	v := ipsecFixtureResource(link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30"))
	command := func(id, action string, v protocol.Resource) protocol.Command {
		c := cmd(id, action, v, 0)
		c.Version = c.WireVersion()
		return c
	}
	// Fixture only: establish a managed resource through ordinary journal API.
	execute(t, j, command("create", "ensure", v), "remote", "verified")
	remove := command("remove", "remove", v)
	execute(t, j, remove, "remote", "uncertain")
	r := execute(t, j, command("resolve", "reconcile", v), "local", "verified")
	original := execute(t, j, remove, "remote", "verified")
	for _, r := range []protocol.Receipt{r, original} {
		if r.Observed != "absent" || !strings.Contains(r.Detail, "retirement is not established") {
			t.Fatal(r)
		}
	}
	s, e := j.Status(ctx, v.Key())
	if e != nil || s["pending"] != "" || s["managed"] != false {
		t.Fatal(s, e)
	}
	v2 := v
	v2.Instance = "lnk_22222222222222222222222222222222"
	execute(t, j, command("claim-reuse", "ensure", v2), "remote", "verified")
}
