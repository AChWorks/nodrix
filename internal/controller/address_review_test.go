package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestAddressReviewTypedReferences(t *testing.T) {
	for raw, want := range map[string]string{" HOST.Example. ": "host.example", "[2001:0db8::1]": "2001:db8::1", "::ffff:192.0.2.1": "192.0.2.1", "https://host.example": "", "host.example:443": ""} {
		if got := addressReviewHost(raw); got != want {
			t.Fatalf("%q: %q != %q", raw, got, want)
		}
	}
	if got := addressReviewServiceLocator("https://user:secret@HOST.example:443/private"); got != "host.example" {
		t.Fatal(got)
	}
	if got := addressReviewPrefix("192.0.2.1/24"); got != "192.0.2.1" {
		t.Fatal(got)
	}
	c := addressReferenceCollector{address: "old.example", replacement: "new.example"}
	c.management("", protocol.ManagementPathSelection{ControllerURL: "https://OLD.example.:7790", ServerName: "old.example", Primary: "other.example:7790", Alternates: []string{"new.example:7790", "notold.example:7790"}})
	if len(c.items) != 3 || c.items[0].Role != "tls_authority" || c.items[1].Role != "tls_identity" || c.items[2].Match != "replacement" {
		t.Fatal(c.items)
	}
	c.items = nil
	c.management("", protocol.ManagementPathSelection{ControllerURL: "https://old.example:7790"})
	if len(c.items) != 2 || c.items[1].Role != "dial" {
		t.Fatal(c.items)
	}
	c.items = nil
	from := protocol.Resource{Engine: "frp", Instance: "instance", FRP: &protocol.FRP{Credential: "old.example", Client: &protocol.FRPClient{Server: "old.example:7000", ServerName: "new.example", Proxies: []protocol.FRPProxy{{Backend: "notold.example:443"}}}}}
	to := from
	f := *from.FRP
	cl := *f.Client
	cl.Server = "new.example:7000"
	f.Client = &cl
	to.FRP = &f
	if err := c.command(protocol.Command{Resource: from, ConfigurationApplication: &protocol.NativeConfigurationApplication{Target: to}}); err != nil {
		t.Fatal(err)
	}
	if len(c.items) != 4 || c.items[0].Field != "resource.frp.client.server" || c.items[2].Field != "target.frp.client.server" || c.items[2].Match != "replacement" {
		t.Fatal(c.items)
	}
	for _, raw := range []string{"address=old.example&address=new.example", "address=https%3A%2F%2Fold.example", "address=old.example&limit=0", "address=old.example&unexpected=1"} {
		if _, err := ParseAddressReviewQuery("node-a", raw); !errors.Is(err, ErrBrowseQuery) {
			t.Fatalf("accepted %q: %v", raw, err)
		}
	}
}

func TestAddressReviewPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_ADDRESS_REVIEW_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private PostgreSQL address review fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_address_review" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select empty private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var tables int
	err = conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables)
	conn.Close(ctx)
	if err != nil || tables != 0 {
		t.Fatal("fixture not empty", err)
	}
	s, err := Open(ctx, dsn, "address-review-epoch")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const a, b = "review-a", "review-b"
	const old, newIP = "192.0.2.18", "192.0.2.19"
	actor := creationPanelActor("fixture-owner")
	for _, id := range []string{a, b} {
		cert, secret := protocol.Digest([]byte(id)), id+"-fixture-only-enrollment-secret"
		must(s.Register(ctx, protocol.NodeRegistration{Node: id, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: id, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Secret: secret})
		must(err)
	}
	resource := func(id, host string) protocol.Resource {
		return protocol.Resource{Engine: "frp", Instance: id, FRP: &protocol.FRP{Credential: "fixture-ref", Server: &protocol.FRPServer{Control: host + ":7000"}}}
	}
	for _, id := range []string{"present", "gone", "returned", "pending", "uncertain"} {
		must(s.Enqueue(ctx, protocol.Command{ID: "ensure-" + id, Node: b, Action: "ensure", Resource: resource(id, old)}, actor))
	}
	paths := protocol.ManagementPathSelection{Node: b, Epoch: s.epoch, ControllerURL: "https://controller.example.invalid:7790", Primary: old + ":7790", Alternates: []string{newIP + ":7790"}}
	identity := protocol.AgentRuntimeIdentity{Artifact: artifact.Identity{Bytes: 1, SHA256: protocol.Digest([]byte("fixture-artifact"))}, OS: "linux", Arch: "amd64", PID: 1, BootID: "fixture", StartTicks: "1"}
	r, err := s.Poll(ctx, b, protocol.PollRequest{Version: protocol.Version, Node: b, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"frp"}, ResourceFeatures: protocol.ResourceFeatures(), Runtime: &protocol.AgentRuntimeReport{Identity: identity, ManagementPaths: &paths, ManagementChanges: true}})
	must(err)
	for _, cmd := range r.Commands {
		if cmd.ID == "ensure-pending" {
			continue
		}
		state := "verified"
		if cmd.ID == "ensure-uncertain" {
			state = "uncertain"
		}
		receipt := protocol.NewReceipt(cmd, state, "fixture")
		if state == "verified" {
			receipt.Observed = "present"
		}
		must(s.AcceptReceipt(ctx, b, receipt))
	}
	// Deliberately construct retained fence and absence combinations in the
	// disposable database; no native effects or fabricated live observations.
	for _, id := range []string{"gone", "returned"} {
		_, err = s.db.Exec(ctx, "INSERT INTO local_evidence(node,id,command,receipt) SELECT node,id,command,receipt FROM jobs WHERE id=$1", "ensure-"+id)
		must(err)
		_, err = s.db.Exec(ctx, "INSERT INTO returned_state(node,resource,fence,spec,present,operation_id) SELECT node,resource,verified_fence,spec,true,operation_id FROM desired WHERE node=$1 AND resource=$2", b, "frp:"+id)
		must(err)
	}
	_, err = s.db.Exec(ctx, "UPDATE desired SET present=false WHERE node=$1 AND resource='frp:gone'", b)
	must(err)
	_, err = s.db.Exec(ctx, "UPDATE resource_authority SET fence=fence+1 WHERE node=$1 AND resource='frp:returned'", b)
	must(err)
	_, err = s.db.Exec(ctx, "UPDATE returned_state SET fence=fence+1 WHERE node=$1 AND resource='frp:returned'", b)
	must(err)
	// Independent uncertain local receipt remains visible separately.
	_, err = s.db.Exec(ctx, "INSERT INTO local_evidence(node,id,command,receipt) SELECT node,id,command,receipt FROM jobs WHERE id='ensure-uncertain'")
	must(err)
	desired := paths
	desired.Primary = newIP + ":7790"
	sel := protocol.AgentUpdateSelection{ID: "review-maintenance", Node: b, OS: identity.OS, Arch: identity.Arch, Artifact: identity.Artifact, ManagementChange: &protocol.ManagementPathChange{Previous: paths, Desired: desired}}
	req := protocol.AgentUpdateRequest{AgentUpdateSelection: sel, Version: protocol.Version, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Actor: actor}
	must(req.Validate())
	_, err = s.db.Exec(ctx, "INSERT INTO agent_updates(id,node,writer_generation,request,fingerprint) VALUES($1,$2,$3,$4,$5)", req.ID, b, s.writerGeneration, req, req.Fingerprint())
	must(err)
	service := ServiceChange{ID: "review-service", Name: "Fixture", CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, Endpoints: []ServiceEndpoint{{ID: "web", Address: old, Protocol: "tcp", Port: 443}}, Bindings: []ServiceBindingSelection{}, PathRunIDs: []string{}}
	_, err = s.SaveService(ctx, service, actor)
	must(err)
	service.ID = "retired-service"
	service.Retired = true
	_, err = s.SaveService(ctx, service, actor)
	must(err)
	_, err = s.db.Exec(ctx, "INSERT INTO ssh_bootstrap_credentials(id,revision,address,account,host_key_sha256,sealed) VALUES('fixture-ssh','rev-1',$1,'fixture-account','fixture-key',$2)", old+":22", []byte("fixture-sealed-secret"))
	must(err)
	q := AddressReviewQuery{Node: a, Address: old, Replacement: newIP, Limit: 2}
	got := map[string]AddressReferenceRecord{}
	for i := 0; i < 20; i++ {
		page, e := s.ReviewAddressReferences(ctx, q)
		must(e)
		if page.AsOf.IsZero() || page.Scope != "retained_literal_references" || len(page.Items) > 2 {
			t.Fatal(page)
		}
		raw, _ := json.Marshal(page)
		if strings.Contains(string(raw), "fixture-sealed-secret") || strings.Contains(string(raw), "fixture-account") || strings.Contains(string(raw), "fixture-ref") {
			t.Fatal("unnecessary protected record fields exposed")
		}
		for _, item := range page.Items {
			key := item.Kind + "/" + item.Object
			if _, ok := got[key]; ok {
				t.Fatal("duplicate page item", key)
			}
			got[key] = item
		}
		if page.NextCursor == "" {
			break
		}
		invalid := q
		invalid.Cursor = page.NextCursor
		invalid.Address = newIP
		if _, e := s.ReviewAddressReferences(ctx, invalid); !errors.Is(e, ErrBrowseQuery) {
			t.Fatal("cursor scope", e)
		}
		q.Cursor = page.NextCursor
	}
	for _, key := range []string{"native/frp:present", "native/frp:returned", "operation/frp:pending", "operation/frp:uncertain", "local_operation/frp:uncertain", "management/management", "maintenance/management", "service/review-service", "ssh/fixture-ssh"} {
		if _, ok := got[key]; !ok {
			t.Errorf("missing %s: %+v", key, got)
		}
	}
	if _, ok := got["native/frp:gone"]; ok {
		t.Fatal("superseded absence resurrected")
	}
	if _, ok := got["service/retired-service"]; ok {
		t.Fatal("retired service exposed as current")
	}
	if got["native/frp:returned"].State != "returned" || got["operation/frp:uncertain"].State != "uncertain" || len(got["management/management"].References) != 2 {
		t.Fatal(got)
	}
	// Local authority must not erase retained address evidence. An
	// authenticated takeover only advances the fence: it is NOT proof
	// of the selected native configuration. Positive local receipts
	// may arrive out of order, so do not infer a current spec from them.
	local := func(id, action string, r protocol.Resource, fence int64, observed string) {
		t.Helper()
		c := protocol.Command{Version: protocol.Version, ID: id, Node: b, Epoch: s.epoch, Fence: fence, Actor: "local-uid:0", Action: action, Resource: r}
		receipt := protocol.NewReceipt(c, "verified", "fixture local effect")
		receipt.LocalAuthority = action != "release"
		if action == "takeover" || action == "release" {
			receipt.CurrentFence++
		}
		receipt.Observed = observed
		must(s.AcceptLocal(ctx, b, protocol.LocalEvidence{Command: c, Receipt: receipt}))
	}
	prior := resource("present", old)
	replacement := resource("present", newIP)
	// Another resource is created exclusively under local authority.
	only := resource("local-only", old)
	unobserved := resource("unobserved", old)
	local("take-present", "takeover", prior, 0, "")
	// A verified central absence supersedes the older returned present
	// record even when takeover advances authority afterwards.
	local("take-gone", "takeover", resource("gone", old), 0, "")
	local("remove-present-local", "remove", prior, 1, "absent")
	local("ensure-present-new-local", "ensure", replacement, 1, "present")
	local("take-only", "takeover", only, 0, "")
	local("ensure-only", "ensure", only, 1, "present")
	local("take-unobserved", "takeover", unobserved, 0, "")
	// Upload a legacy verified but observation-less receipt; it must
	// not manufacture a qualified configuration.
	local("ensure-unobserved", "ensure", unobserved, 1, "")
	records := func() []AddressReferenceRecord {
		t.Helper()
		q := AddressReviewQuery{Node: a, Address: old, Replacement: newIP, Limit: 1}
		var result []AddressReferenceRecord
		for i := 0; i < 40; i++ {
			page, e := s.ReviewAddressReferences(ctx, q)
			must(e)
			result = append(result, page.Items...)
			if page.NextCursor == "" {
				return result
			}
			q.Cursor = page.NextCursor
		}
		t.Fatal("pagination did not terminate")
		return nil
	}
	checkLocal := func(rows []AddressReferenceRecord, wantLocal bool) {
		t.Helper()
		m := map[string]AddressReferenceRecord{}
		for _, row := range rows {
			key := row.Kind + "/" + row.Record
			if _, found := m[key]; found {
				t.Fatalf("duplicate page record %s", key)
			}
			m[key] = row
		}
		for key, want := range map[string]bool{
			"local_prior/ensure-gone":                  false,
			"local_prior/ensure-present":               wantLocal,
			"local_evidence/ensure-present-new-local":  wantLocal,
			"local_evidence/ensure-only":               true,
			"local_evidence/delayed-present-old-fence": false,
			"local_evidence/take-present":              false,
			"local_evidence/take-only":                 false,
			"local_evidence/remove-present-local":      false,
			"local_evidence/ensure-unobserved":         false,
			"native/ensure-present":                    false,
			"native/release-present-local":             !wantLocal,
		} {
			if _, found := m[key]; found != want {
				t.Errorf("%s: present=%v, want=%v", key, found, want)
			}
		}
		if wantLocal {
			p, e := m["local_prior/ensure-present"], m["local_evidence/ensure-present-new-local"]
			if p.State != "prior_intent" || p.Fence == nil || *p.Fence != 0 || p.LocalAuthority == nil || !*p.LocalAuthority ||
				e.State != "local_present" || e.Fence == nil || *e.Fence != 1 || e.LocalAuthority == nil || !*e.LocalAuthority ||
				len(e.References) == 0 || e.References[0].Match != "replacement" {
				t.Errorf("incorrect local evidence qualification: prior=%+v evidence=%+v", p, e)
			}
		}
	}
	checkLocal(records(), true)
	// Release publishes the native observed spec at the next fence;
	// the prior local-era candidates must leave the current review.
	local("release-present-local", "release", replacement, 1, "present")
	// Delayed positive evidence must not move authority backwards or
	// reintroduce an old-fence local configuration into this review.
	local("delayed-present-old-fence", "ensure", prior, 1, "present")
	checkLocal(records(), false)

	// Exercise the same owner-local HTTP handler consumed by CLI.
	w := httptest.NewRecorder()
	s.Local(time.Second).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/nodes/"+a+"/address-review?address="+old+"&limit=2", nil))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.Local(time.Second).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/nodes/"+a+"/address-review?address="+old+"&address="+newIP, nil))
	if w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
}
