package main

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/agent"
	native "github.com/AChWorks/nodrix/packaging/systemd"
)

func enrollmentCredential(ctx context.Context, args []string, out, help io.Writer) error {
	f := flag.NewFlagSet("enrollment credential", flag.ContinueOnError)
	f.SetOutput(help)
	cfg := f.String("config", filepath.Join(native.DefaultAgentIdentityDirectory, nodeIdentityConfig), "protected Agent configuration")
	cert := f.String("certificate", "", "replacement public client chain PEM")
	key := f.String("key", "", "replacement protected Agent key PEM")
	previous := f.String("previous", "", "current Controller client certificate SHA-256")
	supersede := f.String("supersede", "", "exact pending digest to supersede, if selected")
	public := f.Bool("pem", false, "only export the currently selected public client chain")
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if f.NArg() != 0 || !filepath.IsAbs(*cfg) {
		return lifecycleArgument("select the absolute protected Agent configuration")
	}
	var c agentConfig
	if err := readSelectedConfig(*cfg, &c); err != nil {
		return err
	}
	loaded, err := loadTLS(c.TLS, false)
	if err != nil {
		return err
	}
	base := loaded.config.Certificates[0]
	if *public {
		if *cert != "" || *key != "" || *previous != "" || *supersede != "" {
			return lifecycleArgument("select export or recovery")
		}
		chain, err := agent.EffectiveClientChain(c.Journal, c.Node, c.Epoch, base)
		if err != nil {
			return err
		}
		for _, der := range chain {
			if err = pem.Encode(out, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
				return err
			}
		}
		return nil
	}
	if !filepath.IsAbs(*cert) || !filepath.IsAbs(*key) {
		return lifecycleArgument("select absolute client certificate and protected key paths")
	}
	chain, err := readConfigBytes(*cert)
	if err != nil {
		return err
	}
	private, err := readIdentityPrivate(*key)
	if err != nil {
		return err
	}
	defer clear(private)
	next, err := tls.X509KeyPair(chain, private)
	if err != nil {
		return lifecycleArgument("select a matching client certificate and protected private key")
	}
	selection, err := agent.StageClientCredential(ctx, c.Journal, c.Node, c.Epoch, base, next, *previous, *supersede)
	if err != nil {
		return err
	}
	return emitRecovery(out, selection)
}
