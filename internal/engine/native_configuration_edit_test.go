package engine

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestRetainedNativeConfigurationPreparation(t *testing.T) {
	clone := func(v protocol.Resource) protocol.Resource {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var c protocol.Resource
		if err = json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	identity := func(v protocol.Resource) nativeInstanceIdentity {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return nativeInstanceIdentity{Resource: v.Key(), Spec: protocol.Digest(raw), Binary: protocol.Digest([]byte("fixture binary"))}
	}
	for _, mode := range []string{"backhaul", "frp-server", "frp-client", "frp-legacy-client"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			credentials, dir := filepath.Join(root, "credentials"), filepath.Join(root, "instance")
			uid, gid := os.Geteuid(), os.Getegid()
			if err := os.Mkdir(credentials, 0700); err != nil {
				t.Fatal(err)
			}
			for name, raw := range map[string][]byte{
				"fixture": []byte("fixture-original-token"),
				"admin":   []byte(`{"user":"fixture-original-user","password":"fixture-original-password"}`),
			} {
				if err := os.WriteFile(filepath.Join(credentials, name), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			var from, to protocol.Resource
			var layout nativeFileLayout
			var files map[string][]byte
			var err error
			switch mode {
			case "backhaul":
				from = backhaulRuntimeSpec()
				logLevel, webPort := "info", uint16(19004)
				from.Backhaul.Native = &protocol.BackhaulNativeConfig{Mappings: []protocol.BackhaulMapping{{Bind: from.Backhaul.Entry, Backend: from.Backhaul.Backend}}, Options: protocol.BackhaulOptions{LogLevel: &logLevel, WebPort: &webPort}}
				from.Backhaul.Entry, from.Backhaul.Backend = "", ""
				to = clone(from)
				next := "debug"
				to.Backhaul.Native.Options.LogLevel = &next
				layout = backhaulLayout(from, uint32(gid))
				files, err = backhaulInstanceFiles(identity(from), from, credentials, dir, uint32(uid), "")
			case "frp-server":
				from = protocol.Resource{Engine: "frp", Instance: "fixture", FRP: &protocol.FRP{Credential: "fixture", Server: &protocol.FRPServer{Control: "127.0.0.1:29000", Registration: &protocol.FRPRegistrationConfig{Bind: "127.0.0.1:29001", Credential: "admin"}}}}
				to = clone(from)
				to.FRP.Server.ForceTLS = true
			default:
				from = protocol.Resource{Engine: "frp", Instance: "fixture", FRP: &protocol.FRP{Credential: "fixture", Client: &protocol.FRPClient{Server: "127.0.0.1:29000", Proxies: []protocol.FRPProxy{{Name: "fixture", Protocol: "tcp", Backend: "127.0.0.1:29002", RemotePort: 29003}}}}}
				to = clone(from)
				to.FRP.Client.ClientID = "edited-client"
			}
			if err != nil {
				t.Fatal(err)
			}
			if from.Engine == "frp" {
				d, e := frpDefinition(from)
				if e != nil {
					t.Fatal(e)
				}
				if mode == "frp-legacy-client" {
					retry := false
					d.Client.LoginFailExit = &retry
				}
				raw, refs, e := d.render(dir)
				if e != nil {
					t.Fatal(e)
				}
				layout = frpLayout(refs, uint32(gid))
				files, err = frpInstanceFiles(identity(from), raw, refs, credentials, uint32(uid), "")
				if err != nil {
					t.Fatal(err)
				}
			}
			if err = publishNativeInstance(dir, uid, gid, gid, files, layout.Mutable...); err != nil {
				t.Fatal(err)
			}
			// The external credential source is unavailable. Only the
			// exact retained native material can participate in the edit.
			if err = os.RemoveAll(credentials); err != nil {
				t.Fatal(err)
			}
			source, target := identity(from), identity(to)
			op := protocol.Digest([]byte("fixture configuration edit"))
			p, next, err := prepareNativeConfigurationReplacement(from, to, source, target, dir, uint32(uid), layout, op)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(next)
			switch mode {
			case "backhaul":
				if !bytes.Contains(next, []byte(`log_level = "debug"`)) || !bytes.Contains(next, []byte("fixture-original-token")) {
					t.Fatal("original credential or new setting missing")
				}
			case "frp-server":
				var c frpServerConfig
				if json.Unmarshal(next, &c) != nil || !c.Transport.TLS.Force || c.WebServer == nil || c.WebServer.User != "fixture-original-user" || c.WebServer.Password != "fixture-original-password" {
					t.Fatal("retained FRP material or native setting missing")
				}
			default:
				var c frpClientConfig
				if json.Unmarshal(next, &c) != nil || c.ClientID != "edited-client" {
					t.Fatal("native setting missing")
				}
				if mode == "frp-legacy-client" && (c.LoginFailExit == nil || *c.LoginFailExit) {
					t.Fatal("legacy default not retained")
				}
				if mode == "frp-client" && c.LoginFailExit != nil {
					t.Fatal("omission changed")
				}
			}
			if !reflect.DeepEqual(p.Before.Marker.Materials, p.After.Materials) {
				t.Fatal("unchanged material digests changed")
			}
			prepared, err := json.Marshal(p)
			if err != nil || bytes.Contains(prepared, []byte("fixture-original-")) {
				t.Fatal("private material leaked into plan")
			}
			if m, e := readNativeInstance(source, dir, uint32(uid), layout); e != nil || m == nil {
				t.Fatal("preparation changed existing instance", e)
			}
			// Exact local exchange, not process activation. Existing
			// certificate/material files survive, including rollback.
			if err = p.exchange(dir, uid, gid, gid, layout, map[string][]byte{layout.Config: next}, true, syncDir); err != nil {
				t.Fatal(err)
			}
			if m, e := readNativeInstance(target, dir, uint32(uid), layout); e != nil || m == nil {
				t.Fatal("target readback failed", e)
			}
			if err = p.exchange(dir, uid, gid, gid, layout, nil, false, syncDir); err != nil {
				t.Fatal(err)
			}
			if m, e := readNativeInstance(source, dir, uint32(uid), layout); e != nil || m == nil {
				t.Fatal("rollback readback failed", e)
			}
			changed := clone(to)
			if changed.Backhaul != nil {
				changed.Backhaul.Credential = "other"
			} else {
				changed.FRP.Credential = "other"
			}
			if _, raw, e := prepareNativeConfigurationReplacement(from, changed, source, identity(changed), dir, uint32(uid), layout, protocol.Digest([]byte("different material"))); e == nil || raw != nil {
				t.Fatal("configuration-only plan silently changed credential selection")
			}
		})
	}
}
