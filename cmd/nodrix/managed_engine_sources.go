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
		repo, version = "ach1992/simple-tun-link", "v0.1.47"
		name = nativeSTLArchiveName(version, osName, arch)
		ids = map[string]artifact.Identity{
			"amd64": {Bytes: 7560149, SHA256: "276402dfb5ea07f6a14269bd52181e8eb98e3c189a89256bb66b373cce0bc7e9"},
			"arm64": {Bytes: 6830149, SHA256: "79890b50ccf825a099df65ff395491f707e588ceadf21c40f02ee721a5d8cd59"},
		}
	case "stl-wss":
		repo, version = "erebe/wstunnel", "v11.0.0"
		name = "wstunnel_11.0.0_linux_" + arch + ".tar.gz"
		ids = map[string]artifact.Identity{
			"amd64": {Bytes: 5597883, SHA256: "9708a99717b5a951453c2ff7c14c25d3418d02ca7fcb96fdb382a8f2083bab5e"},
			"arm64": {Bytes: 5194307, SHA256: "b86abf73e340ed0c3ff9a77a5458aa27213784920ec65513132b36def45edc94"},
		}
	case "stl-quic":
		repo, version = "HyNetwork/hysteria", "app/v2.13.0"
		name = "hysteria-linux-" + arch
		ids = map[string]artifact.Identity{
			"amd64": {Bytes: 23924898, SHA256: "907ba8c9693edb104b20582681fb7dc15639d5b64a9cbb616a7b539190a86691"},
			"arm64": {Bytes: 22151330, SHA256: "a68a61a84452ca250ce0368202521965ca9cc9d801a404f1dc9008ac6cf677a7"},
		}
	case "backhaul":
		repo, version = "Musixal/Backhaul", "v0.7.2"
		name, member = "backhaul_linux_"+arch+".tar.gz", "backhaul"
		ids = map[string]artifact.Identity{
			"amd64": {Bytes: 3791128, SHA256: "57bf95c2eabeddb1152d2e94ac42f4310883ce0fb909ee2a57bd53503b2dabbc"},
			"arm64": {Bytes: 3496457, SHA256: "9a424c97ff16fc3f682e8314c418790d2b5bf3136e008edbb6cd402ea00999f6"},
		}
	case "frps", "frpc":
		repo, version = "fatedier/frp", "v0.73.0"
		base := "frp_" + version[1:] + "_linux_" + arch
		name, member = base+".tar.gz", base+"/"+component
		ids = map[string]artifact.Identity{
			"amd64": {Bytes: 14784011, SHA256: "9fdf16309634dcee8ef9158de71384a923b7d0ddaa9a20bce86bcbab4d79a32e"},
			"arm64": {Bytes: 13129054, SHA256: "c90ec4f6d315ec016f238b30057bf1040346b3d6105ac1e09e4ac350a9cd2efa"},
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

// Select a retained installer only for the exact installed Core digest.
// Never replace an explicitly selected source or upgrade to obtain a helper.
func previousManagedSTLSource(osName, arch, digest string) (managedEngineSource, bool) {
	if osName != "linux" {
		return managedEngineSource{}, false
	}
	version := "v0.1.43"
	var core string
	var id artifact.Identity
	switch arch {
	case "amd64":
		core = "edc165780cee44f95e254e2a7bbb2223ba2c83e5c231ac37f369b5414cb94fd0"
		id = artifact.Identity{Bytes: 7406229, SHA256: "b8f769fcb951da8c168b629b3713242598911bf3031c7afe86bc5ca501a31bce"}
	case "arm64":
		core = "47f96093461a680ea7b5ba37cb22dae107f82bb2032e8de7308eed896a2c6f09"
		id = artifact.Identity{Bytes: 6681826, SHA256: "51fa94676a58f56411a07873f67603b3e2f31c94cea84e35b9607d570bd2cea0"}
	default:
		return managedEngineSource{}, false
	}
	if digest != core {
		version = "v0.1.45"
		switch {
		case arch == "amd64" && digest == "248b32c021398e2a50db8343864b5c7ce9d8e824960180c85049248fa6cbc5a5":
			id = artifact.Identity{Bytes: 7492031, SHA256: "870ffbcf40217ea4994c919d2ecb1545e908c22e54dc27df961b29247b6fdb91"}
		case arch == "arm64" && digest == "b4fc45f830ec3598bcc2453818e5bd8f13ca4156ad057d7ca02de0da6f0830a1":
			id = artifact.Identity{Bytes: 6768812, SHA256: "1691833c71e7fafe1a8ab418a800905678cf81ae173944c544b860a863d09710"}
		default:
			return managedEngineSource{}, false
		}
	}

	return managedEngineSource{
		Release: deployment.ReleaseExecutable{Component: "stl", Version: version, OS: osName, Arch: arch, Identity: id},
		Sources: []deployment.ArtifactSource{{Kind: deployment.OfficialSource, Locator: "https://github.com/ach1992/simple-tun-link/releases/download/" + version + "/" + nativeSTLArchiveName(version, osName, arch)}},
	}, true
}

func (m *managedEngineRuntime) selectedSource(component string) (managedEngineSource, bool, error) {
	// This protected file is read locally. No source, path or digest is
	// accepted in a remote resource command.
	sources := map[string]managedEngineSource{}
	if err := readOptionalManagedSources(m.configPath+".engine-sources.json", &sources); err != nil {
		return managedEngineSource{}, false, err
	}
	s, ok := sources[component]
	if ok && (s.Release.Component != component || s.Release.OS != runtime.GOOS || s.Release.Arch != runtime.GOARCH || ((component == "stl" || component == "stl-wss" || component == "stl-quic") && s.Member != "")) {
		return managedEngineSource{}, false, errors.New("local engine source does not match requested component and platform")
	}
	return s, ok, nil
}

func (m *managedEngineRuntime) source(component string) (managedEngineSource, error) {
	s, selected, err := m.selectedSource(component)
	if err != nil || selected {
		return s, err
	}
	return initialManagedEngineSource(component, runtime.GOOS, runtime.GOARCH)
}

// Preserve explicit source precedence for a fresh or retained Core.
func (m *managedEngineRuntime) stlInstallSource(installedDigest string) (managedEngineSource, error) {
	src, selected, err := m.selectedSource("stl")
	if err != nil || selected {
		return src, err
	}
	if previous, ok := previousManagedSTLSource(runtime.GOOS, runtime.GOARCH, installedDigest); ok {
		return previous, nil
	}
	return initialManagedEngineSource("stl", runtime.GOOS, runtime.GOARCH)
}
