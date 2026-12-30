package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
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
	c, err := decodeControllerRuntimeConfig(raw)
	if err != nil {
		return nil, err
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

// Configuration validation is shared by startup and the offline proposed
// configuration builder. Neither decoding nor rebinding opens a database.
func decodeControllerRuntimeConfig(raw []byte) (controllerConfig, error) {
	var c controllerConfig
	if err := decodeConfig(bytes.NewReader(raw), &c); err != nil {
		return controllerConfig{}, err
	}
	if c.Operating != nil {
		if err := c.Operating.Validate(); err != nil {
			return controllerConfig{}, err
		}
	}
	if c.PublicChecks != nil {
		if err := c.PublicChecks.Validate(); err != nil {
			return controllerConfig{}, err
		}
	}
	if c.RequestBytes <= 0 || c.RequestTimeout <= 0 {
		return controllerConfig{}, errors.New("positive request envelope/time budget required")
	}
	return c, nil
}

// controllerRestoreBinding is chosen independently of the archive. All
// deployment fields below are explicitly replaced, including a caller's
// choice of environment-based DB settings or no local owner UIDs.
// This does not prove connectivity, privilege, endpoint/trust compatibility
// or writer revocation. Those must be reconciled before activation.
type controllerRestoreBinding struct {
	DSN, Listen, Socket string
	LocalOwners         []uint32
	// Backup schedules and retention contain deployment-specific local paths. A proposed
	// replacement must select its policies independently of archived paths.
	BackupSchedules  json.RawMessage
	BackupDeliveries json.RawMessage
	BackupRetention  json.RawMessage
	// Nil reuses staged original TLS. An explicit replacement is chosen
	// independently; staging writes only the proposal, never these paths.
	TLS *tlsFiles
}

func prepareControllerRestoreConfig(original []byte, directory string, binding controllerRestoreBinding) ([]byte, error) {
	c, err := decodeControllerRuntimeConfig(original)
	if err != nil {
		return nil, err
	}
	c.DSN, c.Listen, c.Socket = binding.DSN, binding.Listen, binding.Socket
	c.LocalOwners = binding.LocalOwners
	c.BackupSchedules = binding.BackupSchedules
	c.BackupDeliveries = binding.BackupDeliveries
	c.BackupRetention = binding.BackupRetention
	// Restoring a writer does not implicitly resume archived heavy traffic.
	// The operator can explicitly configure path schedules on the new writer.
	c.PathSchedules = nil
	// Notification destinations and activation are deployment-local.
	// A native restore retains delivery evidence, not permission to
	// transmit to archived recipients or read archived credential paths.
	c.Alerting = nil
	// A restored writer needs an independently selected HTTPS listener and
	// fresh explicit client grants; never reopen the archived endpoint.
	c.RemoteAccess = nil
	// Never activate an issuer key path from an archived writer.
	c.ClientRenewal = nil
	if binding.TLS == nil {
		c.TLS.Cert = filepath.Join(directory, recovery.CertMember)
		c.TLS.Key = filepath.Join(directory, recovery.KeyMember)
		c.TLS.CA = filepath.Join(directory, recovery.CAMember)
	} else {
		c.TLS = *binding.TLS
	}
	// The normal decoder expects duration strings. Keep the same schema
	// and raw optional retention value without adding a second decoder.
	return json.MarshalIndent(struct {
		controllerConfig
		RequestTimeout string `json:"request_timeout"`
	}{c, time.Duration(c.RequestTimeout).String()}, "", "  ")
}

// stageControllerRestore prepares files only. The source epoch is retained
// as recovery evidence, not authority to run another writer. No database
// connection, listener, service installation or restore occurs here.
func stageControllerRestore(ctx context.Context, archive, destination string, binding controllerRestoreBinding) (recovery.Manifest, error) {
	return recovery.Stage(ctx, archive, destination, func(original []byte, directory string) ([]byte, error) {
		return prepareControllerRestoreConfig(original, directory, binding)
	})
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
	leaf, err := x509.ParseCertificate(loaded.tls.Certificates[0].Certificate[0])
	if err != nil {
		return nil, err
	}
	store, err := controller.OpenWithWriterKey(ctx, loaded.config.DSN, loaded.config.Epoch, protocol.WriterKey(leaf))
	if err != nil {
		return nil, err
	}
	if loaded.config.Operating != nil {
		store.ConfigureOperatingOptions(*loaded.config.Operating)
	}
	if loaded.config.PublicChecks != nil {
		store.ConfigurePublicChecks(*loaded.config.PublicChecks)
	}
	return &controllerRuntime{loadedController: loaded, store: store}, nil
}

// createRecoveryBundle is the internal source for subsequent native backup
// orchestration. A profile is supplied by the trusted local caller; external
// database connection and CA signing dependencies remain external. No new
// command, HTTP endpoint, scheduler or restore authority is exposed here.
func (r *controllerRuntime) createRecoveryBundle(ctx context.Context, destination string, options controller.BackupOptions, references ...recovery.ExternalReference) (recovery.Manifest, error) {
	material := r.material
	material.References = references
	return r.store.CreateRecoveryBundle(ctx, destination, material, options)
}

// createCatalogBackup uses the same loaded runtime generation as a direct
// native backup. The catalog path/profile are independently selected by
// the internal caller; no new UI, config or management endpoint yet.
func (r *controllerRuntime) createCatalogBackup(ctx context.Context, catalog string, options controller.BackupOptions, references ...recovery.ExternalReference) (controller.BackupEntry, error) {
	material := r.material
	material.References = references
	return r.store.CreateCatalogBackup(ctx, catalog, material, options)
}
