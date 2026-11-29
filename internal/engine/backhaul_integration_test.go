package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Deliberately unprivileged, loopback-only qualification of the actual
// upstream release and the same config renderer used by the native adapter.
// It is not a deployed systemd or inter-node credential acceptance test.
func TestBackhaulReleaseLoopback(t *testing.T) {
	bin := os.Getenv("NODRIX_TEST_BACKHAUL_BINARY")
	if bin == "" {
		t.Skip("requires an independently verified upstream Backhaul binary")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("absolute artifact path required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	backend, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer backend.Close()
	udpBackend, e := net.ListenPacket("udp4", backend.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer udpBackend.Close()
	go func() {
		for {
			c, e := backend.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, e := udpBackend.ReadFrom(buf)
			if e != nil {
				return
			}
			_, _ = udpBackend.WriteTo(buf[:n], addr)
		}
	}()
	control, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	entry, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		control.Close()
		t.Fatal(e)
	}
	ctlAddr, entryAddr := control.Addr().String(), entry.Addr().String()
	control.Close()
	entry.Close()
	// Per-test fixture material never leaves the isolated process context,
	// command arguments, or logs. No real deployment credentials are used.
	var nonce [32]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		t.Fatal(e)
	}
	token := hex.EncodeToString(nonce[:])
	srv := protocol.Resource{Engine: "backhaul", Instance: "server-fixture", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: ctlAddr, Entry: entryAddr, Backend: backend.Addr().String(), Credential: "fixture", UDP: true}}
	cli := protocol.Resource{Engine: "backhaul", Instance: "client-fixture", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: ctlAddr, Credential: "fixture"}}
	root := t.TempDir()
	start := func(v protocol.Resource) *exec.Cmd {
		t.Helper()
		data, e := renderBackhaul(v, token)
		if e != nil {
			t.Fatal(e)
		}
		file := filepath.Join(root, v.Instance+".toml")
		if e = os.WriteFile(file, data, 0600); e != nil {
			t.Fatal(e)
		}
		log, e := os.CreateTemp(root, v.Instance+"-log-*")
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.CommandContext(ctx, bin, "-c", file)
		cmd.Stdout = log
		cmd.Stderr = log
		if e = cmd.Start(); e != nil {
			log.Close()
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = log.Close() })
		return cmd
	}
	start(srv)
	start(cli)
	payload := make([]byte, 64*1024)
	if _, e = rand.Read(payload); e != nil {
		t.Fatal(e)
	}
	var tcpOK bool
	for ctx.Err() == nil {
		c, e := net.DialTimeout("tcp4", entryAddr, 300*time.Millisecond)
		if e == nil {
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, e = c.Write(payload)
			got := make([]byte, len(payload))
			if e == nil {
				_, e = io.ReadFull(c, got)
			}
			c.Close()
			if e == nil && bytes.Equal(got, payload) {
				tcpOK = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !tcpOK {
		t.Fatal("TCP echo did not return exact payload")
	}
	t.Logf("actual Backhaul TCP receiver echo verified %d bytes in both directions", len(payload))
	packet := payload[:1024]
	udp, e := net.Dial("udp4", entryAddr)
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	var udpOK bool
	for ctx.Err() == nil {
		_ = udp.SetDeadline(time.Now().Add(time.Second))
		if _, e = udp.Write(packet); e != nil {
			continue
		}
		got := make([]byte, len(packet)+1)
		n, e := udp.Read(got)
		if e == nil && bytes.Equal(got[:n], packet) {
			udpOK = true
			break
		}
	}
	if !udpOK {
		t.Fatal("UDP-over-TCP echo did not return exact datagram")
	}
	t.Logf("actual Backhaul UDP-over-TCP receiver echo verified %d bytes in both directions", len(packet))
}
