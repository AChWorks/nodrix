package main

import (
	"runtime"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestRemoteUpdateLocalSourceBoundary(t *testing.T) {
	req := protocol.AgentUpdateRequest{Version: protocol.Version, Epoch: "epoch", Actor: "fixture",
		AgentUpdateSelection: protocol.AgentUpdateSelection{ID: "operation", Node: "node", Release: "v2", OS: runtime.GOOS, Arch: runtime.GOARCH, Artifact: artifact.Identity{Bytes: 10, SHA256: protocol.Digest([]byte("selected"))}, Source: "accepted"}}
	release := deployment.ReleaseExecutable{Component: "nodrix", Version: req.Release, OS: req.OS, Arch: req.Arch, Identity: req.Artifact}
	fixed := remoteUpdateSource{Release: &release, Sources: []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: "/private/selected"}}}
	if p, err := remoteUpdateSelection(fixed, req); err != nil || p.Release == nil || *p.Release != release {
		t.Fatal(p, err)
	}
	altered := req
	altered.Artifact.Bytes++
	if _, err := remoteUpdateSelection(fixed, altered); err == nil {
		t.Fatal("unaccepted artifact admitted")
	}
	altered = req
	altered.OS = "other"
	if _, err := remoteUpdateSelection(fixed, altered); err == nil {
		t.Fatal("foreign platform admitted")
	}
	metadata := remoteUpdateSource{ReleaseInstall: &deployment.ReleaseInstallPlan{
		Request:         deployment.ReleaseRequest{Component: "nodrix", OS: req.OS, Arch: req.Arch, Asset: "nodrix"},
		MetadataSources: []deployment.ArtifactSource{{Kind: deployment.OfficialSource, Locator: "https://fixture.invalid/releases/tags/{version}"}}}}
	p, err := remoteUpdateSelection(metadata, req)
	if err != nil || p.ReleaseInstall.ExpectedIdentity != req.Artifact || p.ReleaseInstall.MetadataSources[0].Locator != "https://fixture.invalid/releases/tags/v2" {
		t.Fatal(p, err)
	}
	if metadata.ReleaseInstall.MetadataSources[0].Locator != "https://fixture.invalid/releases/tags/{version}" {
		t.Fatal("local source mutated")
	}
	for _, tag := range []string{"..", "../other", "%2f", "v2/other", "v2\\other"} {
		altered = req
		altered.Release = tag
		if _, err = remoteUpdateSelection(metadata, altered); err == nil {
			t.Fatal("unexpected metadata locator accepted", tag)
		}
	}
}
