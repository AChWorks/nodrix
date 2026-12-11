package main

import (
	"errors"
	"fmt"
	"runtime"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
)

// Defaults are independently selected initial acquisition identities, not
// requirements to upgrade a compatible installed engine. A local administrator
// may select a different exact release and ordered official/mirror/local sources.
type managedEngineSource struct {
	Release deployment.ReleaseExecutable `json:"release"`
	Sources []deployment.ArtifactSource  `json:"sources"`
	Member  string                       `json:"member,omitempty"`
}

func initialManagedEngineSource(component, osName, arch string) (managedEngineSource, error) {
	if osName != "linux" {
		return managedEngineSource{}, errors.New("no default engine acquisition selected for this host; configure an exact local source")
	}
	var repo, version, name, member string
	var ids map[string]artifact.Identity
	switch component {
	case "stl":
		repo, version = "ach1992/simple-tun-link", "v0.1.43"
		name = nativeSTLArchiveName(version, osName, arch)
		ids = map[string]artifact.Identity{
			"amd64": {Bytes: 7406229, SHA256: "b8f769fcb951da8c168b629b3713242598911bf3031c7afe86bc5ca501a31bce"},
			"arm64": {Bytes: 6681826, SHA256: "51fa94676a58f56411a07873f67603b3e2f31c94cea84e35b9607d570bd2cea0"},
		}
	case "backhaul":
		repo, version = "Musixal/Backhaul", "v0.7.2"
		name, member = "backhaul_linux_"+arch+".tar.gz", "backhaul"
		ids = map[string]artifact.Identity{
			"amd64": {Bytes: 3791128, SHA256: "57bf95c2eabeddb1152d2e94ac42f4310883ce0fb909ee2a57bd53503b2dabbc"},
			"arm64": {Bytes: 3496457, SHA256: "9a424c97ff16fc3f682e8314c418790d2b5bf3136e008edbb6cd402ea00999f6"},
		}
	case "frps", "frpc":
		repo, version = "fatedier/frp", "v0.71.1"
		base := "frp_" + version[1:] + "_linux_" + arch
		name, member = base+".tar.gz", base+"/"+component
		ids = map[string]artifact.Identity{
			"amd64": {Bytes: 14140587, SHA256: "1d9875210972a5d1a62b2dc4c48df45ab0af05d3ca1b5e494a014428259df803"},
			"arm64": {Bytes: 12539075, SHA256: "8edf590b0c396fa42f9c147121a76af83cfc2002b08f5aef0ea1008c43482019"},
		}
	default:
		return managedEngineSource{}, errors.New("unknown managed engine component")
	}
	id, ok := ids[arch]
	if !ok {
		return managedEngineSource{}, fmt.Errorf("no default %s acquisition for %s; select a compatible local artifact or release", component, arch)
	}
	return managedEngineSource{Release: deployment.ReleaseExecutable{Component: component, Version: version, OS: osName, Arch: arch, Identity: id}, Sources: []deployment.ArtifactSource{{Kind: deployment.OfficialSource, Locator: "https://github.com/" + repo + "/releases/download/" + version + "/" + name}}, Member: member}, nil
}

func (m *managedEngineRuntime) source(component string) (managedEngineSource, error) {
	// This protected file is read locally. No source, path or digest is
	// accepted in a remote resource command. A missing override uses defaults.
	sources := map[string]managedEngineSource{}
	if err := readOptionalManagedSources(m.configPath+".engine-sources.json", &sources); err != nil {
		return managedEngineSource{}, err
	}
	if s, ok := sources[component]; ok {
		if s.Release.Component != component || s.Release.OS != runtime.GOOS || s.Release.Arch != runtime.GOARCH || (component == "stl" && s.Member != "") {
			return managedEngineSource{}, errors.New("local engine source does not match requested component and platform")
		}
		return s, nil
	}
	return initialManagedEngineSource(component, runtime.GOOS, runtime.GOARCH)
}
