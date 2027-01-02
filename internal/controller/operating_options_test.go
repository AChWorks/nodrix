package controller

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestOperatingDefaults(t *testing.T) {
	var s Store
	d := s.operatingDefaults()
	if d.ContactAgeSeconds != 120 || d.NodePreview != 64 || d.ConnectionPreview != 64 || d.FindingPreview != 8 || d.JobPreview != 8 || d.LinkPreview != 8 || d.InterfaceWindowSeconds != 86400 || d.BackhaulCertificateSeconds != 31536000 {
		t.Fatal(d)
	}
	for _, o := range []OperatingOptions{{ContactAgeSeconds: -1}, {ContactAgeSeconds: math.MaxInt64}, {JobPreview: math.MaxInt64}, {LinkPreview: -1}, {NodePreview: -1}, {FindingPreview: -1}, {ConnectionPreview: -1}, {InterfaceWindowSeconds: math.MaxInt64}, {BackhaulCertificateSeconds: -10}} {
		if o.Validate() == nil {
			t.Fatal("accepted invalid options", o)
		}
	}
}

func TestOperatingOptionsPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_OPERATING_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private operating fixture")
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil || cfg.Database != "nodrix_stage_b_test_operating" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("use private operating fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	must(err)
	var empty bool
	err = c.QueryRow(ctx, "SELECT NOT EXISTS (SELECT FROM pg_tables WHERE schemaname='public')").Scan(&empty)
	c.Close(ctx)
	must(err)
	if !empty {
		t.Fatal("fixture not empty")
	}
	s, err := Open(ctx, dsn, "fixture")
	must(err)
	defer s.Close()
	_, err = s.db.Exec(ctx, `INSERT INTO nodes(id,certificate,join_digest)
 SELECT 'node-'||n,'cert-'||n,'test' FROM generate_series(1,110) n;
 INSERT INTO resource_authority SELECT id,'stl:demo',1,false FROM nodes;
 INSERT INTO jobs(id,node,resource,command,fingerprint,state)
 SELECT 'job-'||id,id,'stl:demo','{"action":"inspect"}','test','queued' FROM nodes`)
	must(err)
	check := func(nodes, links, jobs int) {
		t.Helper()
		v, e := s.ReadMonitoringOverview(ctx)
		must(e)
		if len(v.Fleet.Summary.Preview) != nodes || len(v.Fleet.Nodes.Items) != nodes || v.Fleet.Summary.Total != 110 || len(v.Links.Items) != links || len(v.RecentJobs) != jobs {
			t.Fatal(len(v.Fleet.Summary.Preview), len(v.Fleet.Nodes.Items), v.Fleet.Summary.Total, len(v.Links.Items), len(v.RecentJobs))
		}
	}
	check(64, 8, 8)
	board, err := s.ReadPanelOverview(ctx)
	must(err)
	if len(board.Fleet.Nodes.Items) != 110 || board.Fleet.Nodes.NextCursor != "" || len(board.Fleet.Summary.Preview) != 64 || board.Fleet.Coverage.Total != 110 {
		t.Fatal("owner board did not retain all authorized rows separately from its preview")
	}
	o := OperatingOptions{NodePreview: 105, LinkPreview: 103, JobPreview: 102, BackhaulCertificateSeconds: 432000}
	must(o.Validate())
	s.ConfigureOperatingOptions(o)
	check(105, 103, 102)
	tx, err := s.db.Begin(ctx)
	must(err)
	defer tx.Rollback(ctx)
	commands, err := pairMaterialCommands("fixture", []PairEndpoint{{Node: "node-1", Resource: protocol.Resource{Engine: "backhaul", Instance: "native", Backhaul: &protocol.Backhaul{Role: "server", Transport: "wss", Tunnel: "192.0.2.1:19000", Native: &protocol.BackhaulNativeConfig{}}}}})
	must(err)
	cmd := commands[0]
	read := func() []byte {
		must(s.retainCreationMaterial(ctx, tx, cmd))
		var cert []byte
		must(tx.QueryRow(ctx, "SELECT material FROM creation_materials WHERE reference=$1", cmd.Resource.Backhaul.TLS.Certificate).Scan(&cert))
		return cert
	}
	cert := read()
	block, _ := pem.Decode(cert)
	if block == nil {
		t.Fatal("certificate PEM missing")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	must(err)
	if leaf.NotAfter.Sub(leaf.NotBefore) != 5*24*time.Hour {
		t.Fatal("validity ignored")
	}
	s.ConfigureOperatingOptions(OperatingOptions{})
	if !bytes.Equal(cert, read()) {
		t.Fatal("retained material was replaced")
	}
}
