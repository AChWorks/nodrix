package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	releasepackaging "github.com/AChWorks/nodrix/packaging"
)

// Exercise the actual copy-ready shell commands and archive/launcher
// generator with an inert selected artifact. Remap only the suggested
// transfer directory to a private fixture; no root, network or service
// effects. The native identity consumer is separately qualified.
func TestOfflineCopyCommandsUseExactLocalBundle(t *testing.T) {
	if _, err := exec.LookPath("unzip"); err != nil {
		t.Skip("unzip unavailable for local archive fixture")
	}
	root := t.TempDir()
	const id = "fixture-local-command"
	const arch = "amd64"
	payload := []byte(`#!/bin/sh
set -eu
[ "$1" = setup ] && [ "$2" = agent ]
case "$3" in
-prepare-profile)
    [ "$4" = "$PWD/profile.json" ] && [ -s "$4" ]
    printf '%s\n' '{"request":"fixture"}'
    ;;
-finish-profile)
    [ "$4" = "$PWD/response.json" ] && [ -s "$4" ]
    printf '%s\n' finished
    ;;
-join)
    printf 'joined:%s\n' "$4"
    ;;
*) exit 1 ;;
esac
`)
	source := filepath.Join(root, "artifact")
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.WriteFile(source, payload, 0600))
	record := independentOnboardingRecord{Mode: "offline", LauncherArch: arch, LocalArtifactSource: source, Profile: independentNodeProfile{ID: id, Version: "v0.0.0-fixture", Artifact: bundleIdentity(payload)}}
	var bundle bytes.Buffer
	must(writeIndependentOfflineBundle(context.Background(), &bundle, record))
	view := &panelIndependentView{OfflineBundleAvailable: true}
	fillIndependentOfflineCommands(view, id, arch)
	if view.OfflineBundleName != offlineBundleName(id) || !strings.HasPrefix(view.OfflineWorkDirectory, offlineTransferDirectory+"/") {
		t.Fatal("download and command paths differ")
	}
	must(os.WriteFile(filepath.Join(root, view.OfflineBundleName), bundle.Bytes(), 0600))
	work := strings.Replace(view.OfflineWorkDirectory, offlineTransferDirectory, root, 1)
	// Any accidental network fallback is observable and fails.
	stub := filepath.Join(root, "bin")
	must(os.Mkdir(stub, 0700))
	network := filepath.Join(root, "network-attempt")
	must(os.WriteFile(filepath.Join(stub, "curl"), []byte("#!/bin/sh\nprintf attempted > \"$OFFLINE_TEST_NETWORK\"\nexit 71\n"), 0700))
	run := func(command string, success bool) []byte {
		t.Helper()
		cmd := exec.Command("sh", "-c", strings.ReplaceAll(command, offlineTransferDirectory, root))
		cmd.Env = append(os.Environ(), "PATH="+stub+":"+os.Getenv("PATH"), "OFFLINE_TEST_NETWORK="+network)
		output, e := cmd.CombinedOutput()
		if (e == nil) != success {
			t.Fatalf("command outcome differs: %v\n%s", e, output)
		}
		if _, e = os.Stat(network); !os.IsNotExist(e) {
			t.Fatal("unexpected network acquisition", e)
		}
		return output
	}
	run(view.PrepareCommand, true)
	request := filepath.Join(work, "request.json")
	before, e := os.ReadFile(request)
	must(e)
	if string(before) != "{\"request\":\"fixture\"}\n" {
		t.Fatal("unexpected request", string(before))
	}
	// Exact replay must not replace unrelated or modified inputs.
	run(view.PrepareCommand, true)
	profile := filepath.Join(work, "profile.json")
	raw, e := os.ReadFile(profile)
	must(e)
	must(os.WriteFile(profile, []byte("different profile"), 0600))
	run(view.PrepareCommand, false)
	after, e := os.ReadFile(request)
	must(e)
	if !bytes.Equal(before, after) {
		t.Fatal("failed preparation replaced request")
	}
	must(os.WriteFile(profile, raw, 0600))
	run(view.ManualPrepareCommand, true)
	must(os.WriteFile(filepath.Join(work, "response.json"), []byte("{}"), 0600))
	if !bytes.Contains(run(view.FinishCommand, true), []byte("finished")) {
		t.Fatal("finish did not use selected response")
	}
	// A connected Node with no release-network access uses the same
	// explicit local launcher and invitation, not prepare/finish exchange.
	plan, e := releasepackaging.NewAgentInstallPlan(record.Profile.Version, "linux", arch, record.Profile.Artifact, "")
	must(e)
	_, local := plan.Commands("fixture-join")
	connected := localBundleJoinCommand(view, local)
	if !bytes.Contains(run(connected, true), []byte("joined:fixture-join")) {
		t.Fatal("connected local command did not use normal Join")
	}
	// Even a replaced launcher plus matching rewritten archive checksum
	// cannot bypass the independently selected launcher digest in the
	// copy-ready Join command.
	launcherPath := filepath.Join(work, view.OfflineLauncherName)
	launcherBefore, e := os.ReadFile(launcherPath)
	must(e)
	sumsPath := filepath.Join(work, "SHA256SUMS")
	sumsBefore, e := os.ReadFile(sumsPath)
	must(e)
	alteredLauncher := []byte("#!/bin/sh\nprintf 'unexpected launcher\\n'\n")
	must(os.WriteFile(launcherPath, alteredLauncher, 0700))
	alteredSums := strings.Replace(string(sumsBefore), bundleIdentity(launcherBefore).SHA256, bundleIdentity(alteredLauncher).SHA256, 1)
	must(os.WriteFile(sumsPath, []byte(alteredSums), 0600))
	run(connected, false)
	must(os.WriteFile(launcherPath, launcherBefore, 0700))
	must(os.WriteFile(sumsPath, sumsBefore, 0600))
	must(os.Remove(filepath.Join(work, view.OfflineArtifactName)))
	run(view.FinishCommand, false)
	// The separate-file path is explicit; missing bytes never contact
	// the network. It is run from the selected files' directory.
	run("(cd "+releasepackaging.ShellQuote(work)+"; "+local+")", false)
	if temps, e := filepath.Glob(filepath.Join(work, ".request.*")); e != nil || len(temps) != 0 {
		t.Fatal("request scratch retained", temps, e)
	}
	unknown := &panelIndependentView{}
	fillIndependentOfflineCommands(unknown, id, "")
	if unknown.OfflineLauncherName != "install-agent.sh" || unknown.OfflineArtifactName != "nodrix" || !strings.Contains(unknown.PrepareCommand, "--artifact ./nodrix --") || strings.Contains(unknown.PrepareCommand, "unzip") {
		t.Fatal("manual alternative guessed target or allowed network acquisition")
	}
}

func TestOfflineCopyCommandsPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, issued := range []bool{false, true} {
			for _, bundled := range []bool{false, true} {
				page := onboardingIdentityTemplateFixture(lang, "create")
				page.Page = "onboarding_offline"
				view := &panelIndependentView{Mode: "offline", ID: "fixture-offline", Node: "fixture-node", State: "onboarding_new", OfflineBundleAvailable: bundled}
				if issued {
					view.State = "pending"
					view.ResponseJSON = "{}"
				}
				fillIndependentOfflineCommands(view, view.ID, "amd64")
				page.Onboarding.Independent = view
				var raw bytes.Buffer
				if err := tpl.ExecuteTemplate(&raw, "panel.html", page); err != nil {
					t.Fatal(err)
				}
				html := raw.String()
				if !strings.Contains(html, view.OfflineWorkDirectory) || !strings.Contains(html, "--artifact ./nodrix-linux-amd64") || !strings.Contains(html, "offline-manual-prepare-command") {
					t.Fatal("missing exact local command/path")
				}
				if bundled && (!strings.Contains(html, view.OfflineBundleName) || !strings.Contains(html, "unzip -n") || !strings.Contains(html, "data-copy-target=\"offline-prepare-command\"")) {
					t.Fatal("missing generated extraction command")
				}
				if issued && (!strings.Contains(html, view.OfflineWorkDirectory+"/response.json") || !strings.Contains(html, "data-copy-target=\"offline-finish-command\"")) {
					t.Fatal("missing exact finish command/path")
				}
				if !issued && !strings.Contains(html, view.OfflineWorkDirectory+"/request.json") {
					t.Fatal("missing request path")
				}
			}
		}
	}
}
