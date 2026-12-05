//go:build ignore

// Opt-in private process fixture helper. Not a public deployment command
// or an authorization/trust implementation. Use the production preparation
// and observation code on explicitly selected fixture paths and PIDs.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("select artifact preparation, observation or version-store operation")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	path := flags.String("path", "", "selected source or installed executable path")
	stage := flags.String("stage", "", "explicit stage directory")
	digest := flags.String("sha256", "", "independently selected expected digest")
	size := flags.Int64("bytes", -1, "selected expected byte length")
	version := flags.String("version", "", "selected fixture build identity")
	pid := flags.Int("pid", 0, "selected fixture main PID")
	storePath := flags.String("store", "", "explicit fixture version store")
	role := flags.String("role", "", "selected application role")
	official := flags.String("official", "", "selected fixture official origin")
	mirror := flags.String("mirror", "", "selected fixture mirror origin")
	metadata := flags.String("metadata", "", "accepted local release metadata fixture")
	assetName := flags.String("asset", "", "selected release asset name")
	expected := flags.String("expected", "", "exact previous selector digest (empty for absent)")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return errors.New("invalid fixture arguments")
	}
	enc := json.NewEncoder(os.Stdout)
	s := deployment.Selection{Component: "nodrix", Version: *version, Members: []deployment.Member{{Name: "nodrix", Identity: artifact.Identity{Bytes: *size, SHA256: *digest}, Executable: true}}}
	switch args[0] {
	case "stage":
		out, err := deployment.Stage(ctx, *stage, s, map[string]string{"nodrix": *path})
		if err != nil {
			return err
		}
		return enc.Encode(out)
	case "inspect":
		return deployment.InspectStage(ctx, *stage, s)
	case "store-create":
		_, err := deployment.CreateVersionStore(ctx, *storePath)
		return err
	case "store-install", "store-acquire", "store-select", "store-selected":
		store, err := deployment.OpenVersionStore(ctx, *storePath)
		if err != nil {
			return err
		}
		v := artifact.Identity{Bytes: *size, SHA256: *digest}
		r := deployment.Role(*role)
		switch args[0] {
		case "store-install":
			out, err := store.Install(ctx, v, *path)
			if err != nil {
				return err
			}
			return enc.Encode(out)
		case "store-acquire":
			var sources []deployment.ArtifactSource
			if *official != "" {
				sources = append(sources, deployment.ArtifactSource{Kind: deployment.OfficialSource, Locator: *official})
			}
			if *mirror != "" {
				sources = append(sources, deployment.ArtifactSource{Kind: deployment.MirrorSource, Locator: *mirror})
			}
			if *path != "" {
				sources = append(sources, deployment.ArtifactSource{Kind: deployment.LocalSource, Locator: *path})
			}
			client := &http.Client{Timeout: 20 * time.Second}
			release := deployment.ReleaseExecutable{Component: "nodrix", Version: *version, OS: runtime.GOOS, Arch: runtime.GOARCH, Identity: v}
			if *metadata != "" {
				resolved, err := deployment.ResolveGitHubRelease(ctx, deployment.ReleaseRequest{Component: release.Component, Version: release.Version, OS: release.OS, Arch: release.Arch, Asset: *assetName}, deployment.ArtifactSource{Kind: deployment.LocalSource, Locator: *metadata}, client)
				if err != nil {
					return err
				}
				release = resolved.Release
			}
			out, err := store.InstallRelease(ctx, release, sources, client)
			if err != nil {
				return err
			}
			return enc.Encode(out)
		case "store-select":
			out, err := store.Select(ctx, r, *expected, v)
			if err != nil {
				return err
			}
			return enc.Encode(out)
		default:
			out, err := store.Selected(ctx, r)
			if err != nil {
				return err
			}
			return enc.Encode(out)
		}
	case "observe":
		var p *int
		if *pid != 0 {
			p = pid
		}
		out, err := deployment.Observe(ctx, *path, p)
		if err != nil {
			return err
		}
		return enc.Encode(out)
	default:
		return errors.New("unknown fixture operation")
	}
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, diagnostic.Describe(err).String())
		os.Exit(1)
	}
}
