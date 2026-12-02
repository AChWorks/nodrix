// Package recovery implements the local, private recovery artifact. An
// integrity-checked bundle is not an authenticated/encrypted remote artifact
// and does not authorize restoring or activating a Controller.
package recovery

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

const (
	LegacyFormatVersion    = 1
	FormatVersion          = 2 // Original dependency-inventory format.
	ReferenceFormatVersion = 3
	ClusterFormatVersion   = 4 // Scoped source cluster observation; optional external references.
	HistoryFormatVersion   = 5 // Explicit omission of raw telemetry observations.
	ManifestMember         = "manifest.json"
	DatabaseMember         = "database.dump"
	ReferencesMember       = "external-references.json"
	ConfigMember           = "controller.json"
	CertMember             = "tls/certificate.pem"
	KeyMember              = "tls/private-key.pem"
	CAMember               = "tls/client-ca.pem"
	archiveStagingPrefix   = ".nodrix-recovery-"
	archiveStagingSuffix   = ".partial"
)

type BackupHistoryScope string

const (
	FullDatabase            BackupHistoryScope = "full_database"
	WithoutTelemetryHistory BackupHistoryScope = "without_telemetry_history"
)

// The zero value preserves full native backup behavior.
func (s BackupHistoryScope) Valid() bool {
	return s == "" || s == FullDatabase || s == WithoutTelemetryHistory
}

// Snapshot describes the exported native database snapshot, not a point-in-time
// recovery/WAL guarantee. StartedAt is the exporting transaction's start.
type Snapshot struct {
	Epoch             string               `json:"epoch"`
	SchemaVersion     int                  `json:"schema_version"`
	PostgreSQLVersion int                  `json:"postgresql_version_num"`
	Database          string               `json:"database"`
	StartedAt         time.Time            `json:"started_at"`
	Dependencies      *DependencyInventory `json:"dependencies,omitempty"`
	// Counts rows actually omitted by this export, not pruned rows or loss.
	OmittedTelemetryObservations *int64 `json:"omitted_telemetry_observations,omitempty"`
}

type Component struct {
	Name   string `json:"name"`
	Bytes  uint64 `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type Manifest struct {
	Version              int         `json:"format_version"`
	DatabaseScope        string      `json:"database_scope"`
	Snapshot             Snapshot    `json:"snapshot"`
	Components           []Component `json:"components"`
	ExternalRequirements []string    `json:"external_requirements"`
}

// Material is the exact captured Controller configuration and corresponding
// loaded TLS material. The caller owns acquisition of a coherent configuration
// generation; independently reading changing files is not a config snapshot.
// In particular, it is not appropriate to silently omit inaccessible keys.
type Material struct {
	Config, Certificate, PrivateKey, ClientCA []byte
	References                                []ExternalReference `json:"-"`
}

func externalRequirements() []string {
	return []string{
		"postgresql_cluster_roles_tablespaces_auth_and_external_dependencies",
		"externally_referenced_configuration_and_credentials",
		"external_ca_signing_and_renewal_material",
		"agent_local_journals_and_spools",
		"deployment_and_controller_writer_reconciliation",
	}
}

func componentNames(references bool) []string {
	names := []string{ConfigMember, CertMember, KeyMember, CAMember, DatabaseMember}
	if references {
		names = append(names, ReferencesMember)
	}
	return names
}

// V3 always declares references; V4/V5 may include the same optional
// component. ValidateManifest checks the exact ordered inventory before use.
func (m Manifest) hasExternalReferences() bool {
	return m.Version == ReferenceFormatVersion ||
		((m.Version == ClusterFormatVersion || m.Version == HistoryFormatVersion) && len(m.Components) == len(componentNames(true)))
}

func invalid(stage, message string) error {
	return diagnostic.Known("recovery."+stage, "validation", errors.New(message))
}

func validateSnapshot(s Snapshot) error {
	if !protocol.ValidID(s.Epoch) || s.SchemaVersion <= 0 || s.PostgreSQLVersion <= 0 || s.Database == "" || s.StartedAt.IsZero() {
		return invalid("snapshot", "incomplete recovery snapshot identity")
	}
	return nil
}

func validateMaterial(s Snapshot, m Material) error {
	// The full configuration schema is owned by the Controller config
	// loader. Preserve its original bytes and check the identity here.
	var identity struct {
		Epoch string `json:"epoch"`
	}
	if err := json.Unmarshal(m.Config, &identity); err != nil {
		return diagnostic.Wrap("recovery.config_identity", err)
	}
	if identity.Epoch != s.Epoch {
		return invalid("config_identity", "configuration and database epochs differ")
	}
	if _, err := tls.X509KeyPair(m.Certificate, m.PrivateKey); err != nil {
		return diagnostic.WithDetail("recovery.tls_keypair", "configuration", "captured TLS certificate and private key are not a usable pair", err)
	}
	if !x509.NewCertPool().AppendCertsFromPEM(m.ClientCA) {
		return invalid("tls_client_ca", "captured client trust material is not a CA certificate bundle")
	}
	// Expiry is deliberately not a backup admission gate. A historical
	// certificate may still be essential recovery material.
	return nil
}

// ctxWriter checks cancellation between writes without buffering a full dump.
type ctxWriter struct {
	ctx context.Context
	w   io.Writer
	n   uint64
}

func (w *ctxWriter) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := w.w.Write(p)
	w.n += uint64(n)
	return n, err
}

func writeComponent(ctx context.Context, z *zip.Writer, name string, write func(io.Writer) error) (Component, error) {
	// pg_dump already compresses its custom-format archive. Stored entries
	// avoid another compression pass and bound verification to actual bytes.
	h := &zip.FileHeader{Name: name, Method: zip.Store}
	h.SetMode(0600)
	entry, err := z.CreateHeader(h)
	if err != nil {
		return Component{}, err
	}
	digest := sha256.New()
	w := &ctxWriter{ctx: ctx, w: io.MultiWriter(entry, digest)}
	if err := write(w); err != nil {
		return Component{}, err
	}
	if w.n == 0 {
		return Component{}, invalid("component", "empty recovery component")
	}
	return Component{Name: name, Bytes: w.n, SHA256: hex.EncodeToString(digest.Sum(nil))}, nil
}

// Create streams a versioned native database bundle to a private, same-directory
// temporary file. The caller supplies a native dump of precisely Snapshot,
// not SQL assembled from application tables. The final name is never replaced.
// A failed/canceled dump does not publish an artifact. If directory sync fails
// after publication, the final file is retained and the error reports the
// uncertain durability boundary; inspect it before retrying.
func Create(ctx context.Context, destination string, snapshot Snapshot, material Material, dump func(context.Context, io.Writer) error) (Manifest, error) {
	r, err := CreateWithReceipt(ctx, destination, snapshot, material, dump)
	return r.Manifest, err
}

// ArchiveReceipt records the actual bytes written by the native bundle
// publisher. It is private trusted evidence, not authenticated provenance
// or proof of a subsequent readback. A nonzero receipt with an error
// means the final name was published but cleanup/durability is uncertain.
type ArchiveReceipt struct {
	Manifest Manifest
	Bytes    uint64
	SHA256   string
}

// CreateWithReceipt shares the existing publication and native ZIP contract.
func CreateWithReceipt(ctx context.Context, destination string, snapshot Snapshot, material Material, dump func(context.Context, io.Writer) error) (receipt ArchiveReceipt, err error) {
	if err := validateSnapshot(snapshot); err != nil {
		return ArchiveReceipt{}, err
	}
	if err := validateDependencies(snapshot.Dependencies); err != nil {
		return ArchiveReceipt{}, err
	}
	if err := validateMaterial(snapshot, material); err != nil {
		return ArchiveReceipt{}, err
	}
	// References are optional operator declarations, not auto-resolved
	// secrets or proof that the dependencies can be recovered.
	version := FormatVersion
	var references []byte
	if material.References != nil {
		if err := validateExternalReferences(material.References); err != nil {
			return ArchiveReceipt{}, err
		}
		references, err = json.Marshal(material.References)
		if err != nil {
			return ArchiveReceipt{}, diagnostic.Wrap("recovery.encode_references", err)
		}
		version = ReferenceFormatVersion
	}
	if snapshot.Dependencies.Cluster != nil {
		version = ClusterFormatVersion
	}
	scope := FullDatabase
	if snapshot.OmittedTelemetryObservations != nil {
		if *snapshot.OmittedTelemetryObservations < 0 {
			return ArchiveReceipt{}, invalid("history_scope", "invalid omitted telemetry row count")
		}
		version = HistoryFormatVersion
		scope = WithoutTelemetryHistory
	}
	if destination == "" || dump == nil {
		return ArchiveReceipt{}, invalid("create", "destination and native snapshot dump are required")
	}
	if err := ctx.Err(); err != nil {
		return ArchiveReceipt{}, diagnostic.Wrap("recovery.create", err)
	}
	return publishPrivateArchive(ctx, destination, func(f *os.File) (ArchiveReceipt, error) {
		// Capture the exact ZIP identity in the existing output pass. No
		// additional copy, archive reread or database snapshot is needed.
		digest := sha256.New()
		counted := &ctxWriter{ctx: ctx, w: io.MultiWriter(f, digest)}
		z := zip.NewWriter(counted)
		manifest := Manifest{Version: version, DatabaseScope: string(scope), Snapshot: snapshot, ExternalRequirements: externalRequirements()}
		for i, data := range [][]byte{material.Config, material.Certificate, material.PrivateKey, material.ClientCA} {
			component, err := writeComponent(ctx, z, componentNames(material.References != nil)[i], func(w io.Writer) error {
				_, e := w.Write(data)
				return e
			})
			if err != nil {
				return ArchiveReceipt{}, diagnostic.Wrap("recovery.write_material", err)
			}
			manifest.Components = append(manifest.Components, component)
		}
		component, err := writeComponent(ctx, z, DatabaseMember, func(w io.Writer) error { return dump(ctx, w) })
		if err != nil {
			return ArchiveReceipt{}, diagnostic.Wrap("recovery.write_database", err)
		}
		manifest.Components = append(manifest.Components, component)
		if material.References != nil {
			component, err := writeComponent(ctx, z, ReferencesMember, func(w io.Writer) error {
				_, err := w.Write(references)
				return err
			})
			if err != nil {
				return ArchiveReceipt{}, diagnostic.Wrap("recovery.write_references", err)
			}
			manifest.Components = append(manifest.Components, component)
		}
		if _, err := writeComponent(ctx, z, ManifestMember, func(w io.Writer) error { return json.NewEncoder(w).Encode(manifest) }); err != nil {
			return ArchiveReceipt{}, diagnostic.Wrap("recovery.write_manifest", err)
		}
		if err := z.Close(); err != nil {
			return ArchiveReceipt{}, diagnostic.Wrap("recovery.finalize_archive", err)
		}
		return ArchiveReceipt{Manifest: manifest, Bytes: counted.n, SHA256: hex.EncodeToString(digest.Sum(nil))}, nil
	})
}

// IsArchiveStagingName recognizes only the private publisher's temporary
// member name format. This is storage attribution, never cleanup authority
// or evidence that a particular publication is abandoned.
func IsArchiveStagingName(name string) bool {
	id, ok := strings.CutPrefix(name, archiveStagingPrefix)
	if !ok {
		return false
	}
	id, ok = strings.CutSuffix(id, archiveStagingSuffix)
	return ok && diagnostic.ValidRequestID(id)
}

// Native creation and explicit remote ingestion share the same private
// staging and atomic no-replace publication. The preparation callback
// must finish content/identity verification before the common sync/link.
func publishPrivateArchive(ctx context.Context, destination string, prepare func(*os.File) (ArchiveReceipt, error)) (receipt ArchiveReceipt, err error) {
	if destination == "" {
		return ArchiveReceipt{}, invalid("create", "explicit archive destination required")
	}
	if err := ctx.Err(); err != nil {
		return ArchiveReceipt{}, diagnostic.Wrap("recovery.create", err)
	}
	dir := filepath.Dir(destination)
	// Use the actual opened directory for publication and sync. Root-relative
	// paths keep staging and the final name in the same directory.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ArchiveReceipt{}, diagnostic.Wrap("recovery.open_destination", err)
	}
	defer root.Close()
	directory, err := root.Open(".")
	if err != nil {
		return ArchiveReceipt{}, diagnostic.Wrap("recovery.open_destination_directory", err)
	}
	defer directory.Close()
	final := filepath.Base(destination)
	if _, err := root.Lstat(final); err == nil {
		return ArchiveReceipt{}, diagnostic.Wrap("recovery.destination_exists", os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return ArchiveReceipt{}, diagnostic.Wrap("recovery.inspect_destination", err)
	}
	tmp := archiveStagingPrefix + diagnostic.NewRequestID() + archiveStagingSuffix
	f, err := root.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ArchiveReceipt{}, diagnostic.Wrap("recovery.create_staging", err)
	}
	defer func() {
		f.Close()
		if cleanup := root.Remove(tmp); cleanup != nil && !errors.Is(cleanup, os.ErrNotExist) {
			err = errors.Join(err, diagnostic.Wrap("recovery.remove_staging", cleanup))
		}
	}()
	receipt, err = prepare(f)
	if err != nil {
		return ArchiveReceipt{}, err
	}
	if err := f.Sync(); err != nil {
		return ArchiveReceipt{}, diagnostic.Wrap("recovery.sync_archive", err)
	}
	if err := f.Close(); err != nil {
		return ArchiveReceipt{}, diagnostic.Wrap("recovery.close_archive", err)
	}
	if err := ctx.Err(); err != nil {
		return ArchiveReceipt{}, diagnostic.Wrap("recovery.before_publication", err)
	}
	// A hard link in the same directory atomically publishes without
	// replacing an existing backup, even under concurrent creation.
	if err := root.Link(tmp, final); err != nil {
		return ArchiveReceipt{}, diagnostic.Wrap("recovery.publish", err)
	}
	if err := root.Remove(tmp); err != nil {
		return receipt, diagnostic.WithDetail("recovery.remove_published_staging", "publication_uncertain", "backup name published; staging cleanup failed; inspect before retrying", err)
	}
	if err := directory.Sync(); err != nil {
		return receipt, diagnostic.WithDetail("recovery.sync_destination", "publication_uncertain", "backup name published; directory durability unconfirmed; inspect before retrying", err)
	}
	return receipt, nil
}

// ValidateManifest checks the versioned metadata contract only. It does
// not verify payload bytes, authenticity or authorization.
func ValidateManifest(m Manifest) error {
	switch m.Version {
	case LegacyFormatVersion, FormatVersion, ReferenceFormatVersion, ClusterFormatVersion:
		if m.DatabaseScope != string(FullDatabase) || m.Snapshot.OmittedTelemetryObservations != nil {
			return invalid("format", "unsupported recovery format or database scope")
		}
	case HistoryFormatVersion:
		if m.DatabaseScope != string(WithoutTelemetryHistory) || m.Snapshot.OmittedTelemetryObservations == nil || *m.Snapshot.OmittedTelemetryObservations < 0 {
			return invalid("history_scope", "explicit telemetry omission and nonnegative row count required")
		}
	default:
		return invalid("format", "unsupported recovery format or database scope")
	}
	if err := validateSnapshot(m.Snapshot); err != nil {
		return err
	}
	if m.Version == LegacyFormatVersion {
		if m.Snapshot.Dependencies != nil {
			return invalid("dependencies", "legacy recovery format cannot contain dependency inventory")
		}
	} else if err := validateDependencies(m.Snapshot.Dependencies); err != nil {
		return err
	}
	if d := m.Snapshot.Dependencies; d != nil && m.Version != HistoryFormatVersion && (d.Cluster != nil) != (m.Version == ClusterFormatVersion) {
		return invalid("dependencies", "source cluster observation does not match recovery format")
	}
	if len(m.Components) != len(componentNames(m.hasExternalReferences())) || len(m.ExternalRequirements) != len(externalRequirements()) {
		return invalid("manifest", "incomplete recovery component or external requirement inventory")
	}
	for i, n := range componentNames(m.hasExternalReferences()) {
		c := m.Components[i]
		if c.Name != n || c.Bytes == 0 || !protocol.ValidDigest(c.SHA256) {
			return invalid("manifest", "invalid recovery component identity, size or digest")
		}
	}
	for i, requirement := range externalRequirements() {
		if m.ExternalRequirements[i] != requirement {
			return invalid("manifest", "unsupported recovery external requirement inventory")
		}
	}
	return nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

type contextReaderAt struct {
	ctx    context.Context
	reader io.ReaderAt
}

func (r *contextReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.ReadAt(p, off)
}

// Inspect validates the exact versioned member inventory and streams every
// member through SHA-256 and ZIP CRC verification. It never extracts paths,
// executes SQL, or opens a database. This detects damage, not malicious
// replacement of both the data and its unkeyed manifest.
func Inspect(ctx context.Context, path string) (Manifest, error) {
	m, _, err := verifyArchive(ctx, path, nil)
	return m, err
}

// InspectMaterial is for trusted, local recovery preparation only. The
// returned material contains private configuration, keys and references.
// Never serialize or log it. All members, including the native database
// stream, are verified from the same open archive before returning.
func InspectMaterial(ctx context.Context, path string) (Manifest, Material, error) {
	return verifyArchive(ctx, path, nil)
}

// verifyArchive owns the opened archive for the whole verification. The
// optional private staging root receives exactly the bytes being verified,
// never a second opening of the source or a path selected by archive data.
// With explicit member names, only those verified components are staged;
// the complete archive is always verified.
func verifyArchive(ctx context.Context, path string, stage *os.Root, stageMembers ...string) (Manifest, Material, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, Material{}, diagnostic.Wrap("recovery.inspect", err)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Manifest{}, Material{}, diagnostic.Wrap("recovery.open_archive", err)
	}
	defer f.Close()
	return verifyOpenedArchive(ctx, f, stage, stageMembers...)
}

// VerifyArchiveFile verifies a caller-owned, opened regular archive.
// ReaderAt leaves the file offset unchanged. The caller retains the
// descriptor and must protect its generation throughout subsequent use.
func VerifyArchiveFile(ctx context.Context, f *os.File) (Manifest, error) {
	m, _, err := verifyOpenedArchive(ctx, f, nil)
	return m, err
}

func verifyOpenedArchive(ctx context.Context, f *os.File, stage *os.Root, stageMembers ...string) (Manifest, Material, error) {
	st, err := f.Stat()
	if err != nil {
		return Manifest{}, Material{}, diagnostic.Wrap("recovery.stat_archive", err)
	}
	if !st.Mode().IsRegular() {
		return Manifest{}, Material{}, invalid("archive", "recovery artifact must be a regular file")
	}
	z, err := zip.NewReader(&contextReaderAt{ctx: ctx, reader: f}, st.Size())
	if err != nil {
		return Manifest{}, Material{}, diagnostic.Wrap("recovery.read_archive", err)
	}
	names := append(componentNames(true), ManifestMember)
	if len(z.File) != len(names) && len(z.File) != len(names)-1 {
		return Manifest{}, Material{}, invalid("archive", "unexpected recovery member inventory")
	}
	files := make(map[string]*zip.File, len(names))
	for _, entry := range z.File {
		// All supported formats use only stored, regular, exactly named entries.
		allowed := false
		for _, name := range names {
			if entry.Name == name {
				allowed = true
				break
			}
		}
		if !allowed || files[entry.Name] != nil || !entry.Mode().IsRegular() || entry.Method != zip.Store ||
			entry.UncompressedSize64 != entry.CompressedSize64 || entry.UncompressedSize64 == 0 {
			return Manifest{}, Material{}, invalid("archive", "unexpected, duplicate or invalid recovery member")
		}
		files[entry.Name] = entry
	}
	if files[ManifestMember] == nil {
		return Manifest{}, Material{}, invalid("archive", "missing recovery manifest")
	}
	readManifest := func() (Manifest, error) {
		r, e := files[ManifestMember].Open()
		if e != nil {
			return Manifest{}, e
		}
		defer r.Close()
		var m Manifest
		d := json.NewDecoder(&contextReader{ctx: ctx, reader: r})
		d.DisallowUnknownFields()
		if e = d.Decode(&m); e != nil {
			return Manifest{}, e
		}
		var extra any
		if e = d.Decode(&extra); !errors.Is(e, io.EOF) {
			if e == nil {
				e = errors.New("trailing recovery manifest data")
			}
			return Manifest{}, e
		}
		return m, nil
	}
	m, err := readManifest()
	if err != nil {
		return Manifest{}, Material{}, diagnostic.Wrap("recovery.read_manifest", err)
	}
	if err := ValidateManifest(m); err != nil {
		return Manifest{}, Material{}, err
	}
	if len(files) != len(componentNames(m.hasExternalReferences()))+1 {
		return Manifest{}, Material{}, invalid("archive", "member inventory does not match recovery format")
	}
	// Configuration and TLS material are needed for semantic identity
	// verification; only those small runtime configuration objects are
	// retained. The database archive is streamed without memory scaling.
	var material Material
	var references []byte
	targets := map[string]*[]byte{ConfigMember: &material.Config, CertMember: &material.Certificate, KeyMember: &material.PrivateKey, CAMember: &material.ClientCA, ReferencesMember: &references}
	for _, c := range m.Components {
		if err := ctx.Err(); err != nil {
			return Manifest{}, Material{}, diagnostic.Wrap("recovery.verify_component", err)
		}
		entry := files[c.Name]
		if entry == nil || entry.UncompressedSize64 != c.Bytes {
			return Manifest{}, Material{}, invalid("component_size", "recovery member size mismatch")
		}
		r, err := entry.Open()
		if err != nil {
			return Manifest{}, Material{}, diagnostic.Wrap("recovery.open_component", err)
		}
		digest := sha256.New()
		var data bytes.Buffer
		var w io.Writer = digest
		if targets[c.Name] != nil {
			w = io.MultiWriter(digest, &data)
		}
		counted := &ctxWriter{ctx: ctx, w: w}
		var readErr error
		if stage == nil || (len(stageMembers) != 0 && !slices.Contains(stageMembers, c.Name)) {
			_, readErr = io.Copy(counted, r)
		} else {
			readErr = writeStageFile(stage, c.Name, func(out io.Writer) error {
				counted.w = io.MultiWriter(w, out)
				_, err := io.Copy(counted, r)
				return err
			})
		}
		closeErr := r.Close()
		if readErr != nil {
			return Manifest{}, Material{}, diagnostic.Wrap("recovery.verify_component", readErr)
		}
		if closeErr != nil {
			return Manifest{}, Material{}, diagnostic.Wrap("recovery.close_component", closeErr)
		}
		if counted.n != c.Bytes || hex.EncodeToString(digest.Sum(nil)) != c.SHA256 {
			return Manifest{}, Material{}, invalid("component_digest", "recovery member integrity mismatch")
		}
		if target := targets[c.Name]; target != nil {
			*target = data.Bytes()
		}
	}
	if err := validateMaterial(m.Snapshot, material); err != nil {
		return Manifest{}, Material{}, err
	}
	if m.hasExternalReferences() {
		material.References, err = decodeExternalReferences(references)
		if err != nil {
			return Manifest{}, Material{}, err
		}
	}
	return m, material, nil
}
