package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/recovery"
)

// loadedController owns one loaded Controller configuration generation.
// The Store and management TLS listener use the same inputs captured for
// recovery. No later filesystem read, reconstruction from defaults, or
// caller-supplied replacement is used for the configuration bundle.
type loadedController struct {
	config   controllerConfig
	tls      *tls.Config
	material recovery.Material
}

func loadControllerRuntime(path string) (*loadedController, error) {
	f, err := openConfig(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	var c controllerConfig
	if err := decodeConfig(bytes.NewReader(raw), &c); err != nil {
		return nil, err
	}
	if c.RequestBytes <= 0 || c.RequestTimeout <= 0 {
		return nil, errors.New("positive request envelope/time budget required")
	}
	t, err := loadTLS(c.TLS, true)
	if err != nil {
		return nil, err
	}
	return &loadedController{
		config: c, tls: t.config,
		material: recovery.Material{
			Config: raw, Certificate: t.certificate,
			PrivateKey: t.privateKey, ClientCA: t.ca,
		},
	}, nil
}

type controllerRuntime struct {
	*loadedController
	store *controller.Store
}

func openControllerRuntime(ctx context.Context, path string) (*controllerRuntime, error) {
	loaded, err := loadControllerRuntime(path)
	if err != nil {
		return nil, err
	}
	store, err := controller.Open(ctx, loaded.config.DSN, loaded.config.Epoch)
	if err != nil {
		return nil, err
	}
	return &controllerRuntime{loadedController: loaded, store: store}, nil
}

// createRecoveryBundle is the internal source for subsequent native backup
// orchestration. A profile is supplied by the trusted local caller; external
// database connection and CA signing dependencies remain external. No new
// command, HTTP endpoint, scheduler or restore authority is exposed here.
func (r *controllerRuntime) createRecoveryBundle(ctx context.Context, destination string, profile controller.NativeDumpProfile) (recovery.Manifest, error) {
	return r.store.CreateRecoveryBundle(ctx, destination, r.material, profile)
}
