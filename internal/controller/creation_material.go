package controller

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"time"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Material selection is deterministic and read-only at preview. Generate
// bytes only inside the confirmed stage's ordinary admission transaction.
func pairMaterialCommands(workflow string, endpoints []PairEndpoint) ([]protocol.Command, error) {
	// Copy only the typed values whose references may change. Preserve
	// omitted versus explicit native options and the caller's selections.
	selected := append([]PairEndpoint(nil), endpoints...)
	for i := range selected {
		r := &selected[i].Resource
		if r.Backhaul != nil {
			v := *r.Backhaul
			r.Backhaul = &v
		}
		if r.FRP != nil {
			v := *r.FRP
			if v.Server != nil {
				server := *v.Server
				if server.Registration != nil {
					registration := *server.Registration
					server.Registration = &registration
				}
				v.Server = &server
			}
			r.FRP = &v
		}
	}
	role := func(r protocol.Resource) string {
		if r.Backhaul != nil && r.Engine == "backhaul" {
			return r.Backhaul.Role
		}
		if r.FRP != nil && r.Engine == "frp" {
			if r.FRP.Server != nil && r.FRP.Client == nil {
				return "server"
			}
			if r.FRP.Client != nil && r.FRP.Server == nil {
				return "client"
			}
		}
		return ""
	}
	token := func(r protocol.Resource) *string {
		if r.Engine == "backhaul" && r.Backhaul != nil {
			return &r.Backhaul.Credential
		}
		if r.Engine == "frp" && r.FRP != nil {
			return &r.FRP.Credential
		}
		return nil
	}
	out := make([]protocol.Command, 0, len(selected))
	for i, ep := range selected {
		r := ep.Resource
		m := protocol.CreationMaterial{WorkflowID: workflow}
		// Read original selections, not an earlier iteration's generated ref.
		var peer *PairEndpoint
		for j := range endpoints {
			p := &endpoints[j]
			if i != j && p.Node != ep.Node && p.Resource.Key() == r.Key() && role(r) != "" && role(p.Resource) != "" && role(p.Resource) != role(r) {
				peer = p
				break
			}
		}
		if t := token(r); t != nil && *t == "" {
			if peer != nil && *token(peer.Resource) != "" {
				*t = *token(peer.Resource)
			} else if peer != nil || role(r) == "server" {
				m.Token = true
				*t = m.Reference(r, ep.Node, "token")
			}
		}
		if r.Backhaul != nil && role(r) == "server" {
			if profile, ok := protocol.BackhaulProfile(r.Backhaul.Transport); ok && profile.TLS && (r.Backhaul.TLS == nil || r.Backhaul.TLS.Certificate == "" && r.Backhaul.TLS.Key == "") {
				host, _, _ := net.SplitHostPort(r.Backhaul.Tunnel)
				if peer != nil {
					if h, _, e := net.SplitHostPort(peer.Resource.Backhaul.Tunnel); e == nil {
						host = h
					}
				}
				if host == "" {
					host = "localhost"
				}
				m.CertificateName = host
				r.Backhaul.TLS = &protocol.BackhaulTLS{Certificate: m.Reference(r, ep.Node, "certificate"), Key: m.Reference(r, ep.Node, "key")}
			}
		}
		if r.FRP != nil && r.FRP.Server != nil && r.FRP.Server.Registration != nil && r.FRP.Server.Registration.Credential == "" {
			m.Registration = true
			r.FRP.Server.Registration.Credential = m.Reference(r, ep.Node, "registration")
		}
		c := protocol.Command{Node: ep.Node, Action: "ensure", Resource: r}
		if m.Token || m.CertificateName != "" || m.Registration {
			c.CreationMaterial = &m
		}
		out = append(out, c)
	}
	return out, nil
}

func materialToken() ([]byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	out := make([]byte, hex.EncodedLen(len(raw)))
	hex.Encode(out, raw)
	clear(raw)
	return out, nil
}

func loadCreationMaterial(ctx context.Context, tx pgx.Tx, c protocol.Command) (protocol.MaterialBundle, error) {
	refs, err := c.CreationMaterial.References(c.Resource, c.Node)
	if err != nil {
		return nil, err
	}
	bundle := protocol.MaterialBundle{}
	for _, ref := range refs {
		var data []byte
		if err = tx.QueryRow(ctx, "SELECT material FROM creation_materials WHERE reference=$1", ref).Scan(&data); err != nil {
			return nil, diagnostic.Known("creation.material.read", "integrity", errors.New("selected generated material is unavailable"))
		}
		bundle[ref] = data
	}
	return bundle, c.ValidateMaterialBundle(bundle)
}

func retainCreationMaterial(ctx context.Context, tx pgx.Tx, c protocol.Command) error {
	refs, err := c.CreationMaterial.References(c.Resource, c.Node)
	if err != nil {
		return err
	}
	exists := map[string]bool{}
	for purpose, ref := range refs {
		var found bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM creation_materials WHERE reference=$1)", ref).Scan(&found); err != nil {
			return err
		}
		exists[purpose] = found
		if !found {
			// A retained selection must never silently get a new identity
			// if an incomplete restore lost its original material.
			var used bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE resource=$1 AND command->'creation_material'->>'workflow_id'=$2 AND
				(command#>>'{resource,backhaul,credential}'=$3 OR command#>>'{resource,frp,credential}'=$3 OR
				 command#>>'{resource,backhaul,tls,certificate}'=$3 OR command#>>'{resource,backhaul,tls,key}'=$3 OR
				 command#>>'{resource,frp,server,tls,certificate}'=$3 OR command#>>'{resource,frp,server,tls,key}'=$3 OR
				 command#>>'{resource,frp,server,registration,credential}'=$3))`, c.Resource.Key(), c.CreationMaterial.WorkflowID, ref).Scan(&used); err != nil {
				return err
			}
			if used {
				return diagnostic.Known("creation.material.restore", "integrity", errors.New("previously selected generated material is missing; restore its retained source"))
			}
		}
	}
	insert := func(purpose string, data []byte) error {
		_, e := tx.Exec(ctx, "INSERT INTO creation_materials(reference,material) VALUES($1,$2)", refs[purpose], data)
		return diagnostic.Wrap("creation.material.retain", e)
	}
	if refs["token"] != "" && !exists["token"] {
		raw, e := materialToken()
		if e != nil {
			return e
		}
		defer clear(raw)
		if e = insert("token", raw); e != nil {
			return e
		}
	}
	if refs["certificate"] != "" {
		if exists["certificate"] != exists["key"] {
			return errors.New("incomplete retained generated certificate pair")
		}
		if !exists["certificate"] {
			cert, key, e := certificates.SelfSigned([]string{c.CreationMaterial.CertificateName}, 365*24*time.Hour, time.Now())
			if e != nil {
				return e
			}
			defer clear(key)
			if e = insert("certificate", cert); e != nil {
				return e
			}
			if e = insert("key", key); e != nil {
				return e
			}
		}
	}
	if refs["registration"] != "" && !exists["registration"] {
		raw, e := materialToken()
		if e != nil {
			return e
		}
		defer clear(raw)
		data, e := json.Marshal(map[string]string{"user": "nodrix", "password": string(raw)})
		if e != nil {
			return e
		}
		defer clear(data)
		if e = insert("registration", data); e != nil {
			return e
		}
	}
	return nil
}

func (p CreationPlanRecord) hasCreationMaterial() bool {
	for _, stage := range p.Stages {
		for _, c := range stage.Commands {
			if c.CreationMaterial != nil {
				return true
			}
		}
	}
	return false
}
