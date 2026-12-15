package main

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	releasepackaging "github.com/AChWorks/nodrix/packaging"
)

// The default transfer directory is guidance, not an Agent install
// path restriction. Separate selection directories avoid mixing files
// from different Nodes; the actual native identity path stays in the
// retained profile. Use the same archive name for download and command.
const offlineTransferDirectory = "/root/nodrix"

func offlineBundleName(id string) string {
	return "nodrix-agent-" + id + ".zip"
}

func fillIndependentRecoveryCommands(view *panelIndependentView, profile independentNodeProfile) {
	q := releasepackaging.ShellQuote
	work := filepath.Join(offlineTransferDirectory, "nodrix-agent-"+profile.ID)
	view.RecoveryRequestPath = filepath.Join(work, "request.json")
	view.RecoveryResponsePath = filepath.Join(work, "response.json")
	view.RecoveryPrepareCommand = "(\nset -e\numask 077\nmkdir -p -- " + q(work) + "\ncd " + q(work) +
		"\ntmp=$(mktemp .request.XXXXXXXXXX)\ntrap 'rm -f -- \"$tmp\"' 0\n" +
		"nodrix enrollment request -directory " + q(profile.Directory) + " > \"$tmp\"\nmv -f -- \"$tmp\" request.json\n)"
	view.RecoveryFinishCommand = "nodrix enrollment finish -directory " + q(profile.Directory) + " -response " + q(view.RecoveryResponsePath)
	if view.OfflineBundleAvailable {
		// The local bundle can recover a previously selected identity
		// without executing the native installation phase.
		view.RecoveryLocalFinishCommand = localBundleHeader(view) +
			q("./"+view.OfflineArtifactName) + " enrollment finish -directory " + q(profile.Directory) + " -response " + q(view.RecoveryResponsePath) + "\n)"
	}
}

func offlineArtifactName(arch string) string {
	if arch == "" {
		return "nodrix"
	}
	return "nodrix-linux-" + arch
}

func fillIndependentOfflineCommands(view *panelIndependentView, id, arch string) {
	q := releasepackaging.ShellQuote
	archive := offlineBundleName(id)
	work := filepath.Join(offlineTransferDirectory, "nodrix-agent-"+id)
	view.OfflineBundleName, view.OfflineWorkDirectory = archive, work
	view.OfflineArtifactName = offlineArtifactName(arch)
	view.OfflineLauncherName = independentLocalLauncher(arch)

	// Use a subshell so an error or umask change never exits or changes
	// the operator's interactive shell. An explicit local source never
	// falls back to the official URL on a missing file.
	launcher := "sh " + q("./"+view.OfflineLauncherName) + " --artifact " + q("./"+view.OfflineArtifactName) + " -- "
	prepare := "tmp=$(mktemp .request.XXXXXXXXXX)\n" +
		"trap 'rm -f -- \"$tmp\"' 0\n" +
		launcher + "-prepare-profile \"$PWD/profile.json\" > \"$tmp\"\n" +
		"mv -f -- \"$tmp\" request.json"
	header := "(\nset -e\numask 077\n"
	view.ManualPrepareCommand = header + "cd " + q(work) + "\n" + prepare + "\n)"
	view.PrepareCommand = view.ManualPrepareCommand
	if view.OfflineBundleAvailable {
		view.PrepareCommand = localBundleHeader(view) + prepare + "\n)"
	}
	view.FinishCommand = header + "cd " + q(work) + "\n" +
		launcher + "-finish-profile \"$PWD/response.json\"\n)"
}

// One exact extraction/verification prefix for the same selection's
// connected Join, disconnected prepare and identity-only recovery.
func localBundleHeader(view *panelIndependentView) string {
	q := releasepackaging.ShellQuote
	return "(\nset -e\numask 077\ncd " + q(offlineTransferDirectory) + "\n" +
		"unzip -n " + q(view.OfflineBundleName) + " -d " + q(view.OfflineWorkDirectory) + "\n" +
		"cd " + q(view.OfflineWorkDirectory) + "\nsha256sum -c SHA256SUMS\n"
}

func localBundleJoinCommand(view *panelIndependentView, verifiedLocalCommand string) string {
	return localBundleHeader(view) + verifiedLocalCommand + "\n)"
}

// Stream the same public identity request as the existing paste/native
// path. Authenticate before decoding file bytes. Browser filenames are
// never used as paths. No second identity or credential workflow.
func readIndependentRequestUpload(w http.ResponseWriter, r *http.Request, s panelSession) (*localNodeIdentityResult, bool, error) {
	reader, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "Invalid upload.", http.StatusBadRequest)
		return nil, false, nil
	}
	first, err := reader.NextPart()
	if err != nil || first.FormName() != "csrf" {
		http.Error(w, "Missing upload confirmation.", http.StatusForbidden)
		return nil, false, nil
	}
	// The fixed CSRF field, not a document or archive size limit.
	token, err := io.ReadAll(io.LimitReader(first, 256))
	if err != nil {
		http.Error(w, "Invalid upload confirmation.", http.StatusForbidden)
		return nil, false, nil
	}
	if !panelCSRF(w, r, s, string(token)) {
		return nil, false, nil
	}
	first.Close()
	part, err := reader.NextPart()
	if err != nil || part.FormName() != "request_file" || part.FileName() == "" {
		return nil, true, onboardingError("identity", "select the public Node request JSON file")
	}
	var request localNodeIdentityResult
	if err = decodeConfig(part, &request); err != nil {
		return nil, true, onboardingError("identity", "select one valid public Node request JSON document")
	}
	part.Close()
	if _, err = reader.NextPart(); err != io.EOF {
		return nil, true, onboardingError("identity", "select one public Node request JSON document")
	}
	return &request, true, nil
}

// Generate a single invocation-private ZIP using the exact retained
// profile and local source. The common artifact consumer verifies bytes
// while writing; the archive is not served until every member is verified
// and the central directory is complete. No second retained artifact
// store, remote fetch, or private issuer/Node credential in the export.
func writeIndependentOfflineBundle(ctx context.Context, out io.Writer, record independentOnboardingRecord) error {
	if (record.Mode != "offline" && !onlineIndependentMode(record.Mode)) || !protocol.ValidID(record.LauncherArch) || record.LocalArtifactSource == "" {
		return onboardingError("source", "matching local release unavailable; download the profile and use an independently verified local launcher/artifact")
	}
	profile, err := json.MarshalIndent(record.Profile, "", "  ")
	if err != nil {
		return err
	}
	profile = append(profile, '\n')
	arch := record.LauncherArch
	launcher, _ := releasepackaging.AgentReleaseLauncher(record.Profile.Version, "linux", arch, record.Profile.Artifact)
	launcherName := independentLocalLauncher(arch)
	binaryName := offlineArtifactName(arch)
	z := zip.NewWriter(out)
	// Known fixed member names; no archive-controlled or browser path.
	create := func(name string, mode os.FileMode) (io.Writer, error) {
		header := &zip.FileHeader{Name: name, Method: zip.Store}
		header.SetMode(mode)
		return z.CreateHeader(header)
	}
	write := func(name string, data []byte, mode os.FileMode) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		w, e := create(name, mode)
		if e != nil {
			return e
		}
		_, e = w.Write(data)
		return e
	}
	if err = write("profile.json", profile, 0600); err != nil {
		return err
	}
	if err = write(launcherName, launcher, 0700); err != nil {
		return err
	}
	binary, err := create(binaryName, 0700)
	if err != nil {
		return err
	}
	if err = deployment.CopyVerifiedLocalMember(ctx, binary, deployment.Member{Name: binaryName, Identity: record.Profile.Artifact, Executable: true}, record.LocalArtifactSource); err != nil {
		return err
	}
	sums := fmt.Sprintf("%s  profile.json\n%s  %s\n%s  %s\n",
		bundleIdentity(profile).SHA256, bundleIdentity(launcher).SHA256, launcherName, record.Profile.Artifact.SHA256, binaryName)
	if err = write("SHA256SUMS", []byte(sums), 0600); err != nil {
		return err
	}
	return z.Close()
}

func (p *panel) independentDownload(mode string) ownerHandler {
	return func(w http.ResponseWriter, r *http.Request, s panelSession) {
		p.serveIndependentDownload(w, r, s, mode)
	}
}

func (p *panel) serveIndependentDownload(w http.ResponseWriter, r *http.Request, s panelSession, mode string) {
	record, err := p.loadIndependentRecord(r.PathValue("id"))
	if err != nil || record.Mode != mode {
		http.NotFound(w, r)
		return
	}
	switch r.PathValue("member") {
	case "profile.json", "response.json":
		var value any = record.Profile
		if r.PathValue("member") == "response.json" {
			response, e := p.independentResponse(record.Profile.ID)
			if e != nil || response == nil {
				http.NotFound(w, r)
				return
			}
			value = response
		}
		raw, e := json.MarshalIndent(value, "", "  ")
		if e != nil {
			http.Error(w, "Public document unavailable", http.StatusUnprocessableEntity)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+r.PathValue("member")+"\"")
		_, _ = w.Write(append(raw, '\n'))
	case "bundle.zip":
		// The file lives only for this HTTP response and has no name on
		// disk after opening. Its exact ZIP is complete before headers.
		if err = panelPrivateDir(p.cfg.State, false); err != nil {
			http.Error(w, "Private installation export unavailable", http.StatusUnprocessableEntity)
			return
		}
		f, e := os.CreateTemp(p.cfg.State, ".nodrix-offline-")
		if e != nil {
			http.Error(w, "Private installation export unavailable", http.StatusUnprocessableEntity)
			return
		}
		defer f.Close()
		if e = os.Remove(f.Name()); e != nil {
			defer os.Remove(f.Name())
			http.Error(w, "Private installation export unavailable", http.StatusUnprocessableEntity)
			return
		}
		if e = writeIndependentOfflineBundle(r.Context(), f, record); e != nil {
			page, ok := p.independentView(w, r, s, mode)
			if !ok {
				return
			}
			_ = p.fillIndependentDetail(r, page.Onboarding, record)
			p.fail(w, r, page, "onboarding.offline.bundle", diagnostic.WithDetail("deployment.offline.bundle", "source_unavailable", "Matching local Agent bundle unavailable. Download the profile separately and use the selected verified release, or restore its exact local source.", e))
			return
		}
		if _, e = f.Seek(0, io.SeekStart); e != nil {
			http.Error(w, "Private installation export unavailable", http.StatusUnprocessableEntity)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+offlineBundleName(record.Profile.ID)+"\"")
		http.ServeContent(w, r, "bundle.zip", time.Time{}, f)
	default:
		http.NotFound(w, r)
	}
}
