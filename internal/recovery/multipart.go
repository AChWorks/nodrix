package recovery

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"syscall"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Multipart ZIPs are transport envelopes, not a new recovery archive version.
// The only two members are a versioned identity and an uninterpreted byte range.
const (
	DefaultPartBytes uint64 = 45_000_000
	partPayload             = "payload.bin"
	partMetadata            = "nodrix-part.json"
	// Bounds the fixed-schema metadata and ZIP framing (including ZIP64).
	// This is envelope space, not a limit on original archive size or count.
	partFramingBytes uint64 = 1024
)

type PartSet struct {
	Bytes        uint64 `json:"bytes"`
	SHA256       string `json:"sha256"`
	PayloadBytes uint64 `json:"payload_bytes"`
}

func (s PartSet) MaxPartBytes() uint64 { return s.PayloadBytes + partFramingBytes }

func (s PartSet) Count() uint64 {
	if s.Bytes == 0 || s.PayloadBytes == 0 {
		return 0
	}
	return (s.Bytes-1)/s.PayloadBytes + 1
}
func (s PartSet) Valid() bool {
	return s.Bytes > 0 && s.Bytes <= math.MaxInt64 && protocol.ValidDigest(s.SHA256) &&
		s.PayloadBytes > 0 && s.PayloadBytes <= math.MaxInt64-partFramingBytes
}
func (s PartSet) Length(index uint64) uint64 {
	if index >= s.Count() {
		return 0
	}
	return min(s.PayloadBytes, s.Bytes-index*s.PayloadBytes)
}

type PartIdentity struct {
	Version int     `json:"version"`
	Set     PartSet `json:"set"`
	Index   uint64  `json:"index"`
	SHA256  string  `json:"sha256"`
}

func (p PartIdentity) valid() bool {
	return p.Version == 1 && p.Set.Valid() && p.Index < p.Set.Count() && protocol.ValidDigest(p.SHA256)
}

// PartPlan binds the exact raw ranges before any external effect. Only hashes
// and layout are retained; no second full-sized copy is required.
type PartPlan struct {
	Set    PartSet  `json:"set"`
	Hashes []string `json:"hashes"`
}

func (p PartPlan) Valid() bool {
	if !p.Set.Valid() || uint64(len(p.Hashes)) != p.Set.Count() {
		return false
	}
	for _, h := range p.Hashes {
		if !protocol.ValidDigest(h) {
			return false
		}
	}
	return true
}

func (p PartPlan) Identity(index uint64) PartIdentity {
	return PartIdentity{Version: 1, Set: p.Set, Index: index, SHA256: p.Hashes[index]}
}

func ValidPartSize(size uint64) bool { return size > partFramingBytes && size <= math.MaxInt64 }

func PlanParts(ctx context.Context, f *os.File, size uint64, digest string, maxPartBytes uint64) (PartPlan, error) {
	if !ValidPartSize(maxPartBytes) {
		return PartPlan{}, invalid("multipart.size", "part size must accommodate ZIP envelope metadata and native file representation")
	}
	s := PartSet{Bytes: size, SHA256: digest, PayloadBytes: maxPartBytes - partFramingBytes}
	return inspectPartPlan(ctx, f, s)
}

func inspectPartPlan(ctx context.Context, f *os.File, s PartSet) (PartPlan, error) {
	if f == nil || !s.Valid() {
		return PartPlan{}, invalid("multipart.plan", "invalid original archive identity or part layout")
	}
	st, err := f.Stat()
	if err != nil {
		return PartPlan{}, err
	}
	if !st.Mode().IsRegular() || st.Size() != int64(s.Bytes) {
		return PartPlan{}, invalid("multipart.plan", "original archive size or type differs")
	}
	p := PartPlan{Set: s}
	full := sha256.New()
	for i := uint64(0); i < s.Count(); i++ {
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(full, h), &contextReader{ctx: ctx, reader: io.NewSectionReader(f, int64(i*s.PayloadBytes), int64(s.Length(i)))})
		if err != nil {
			return PartPlan{}, diagnostic.Wrap("recovery.multipart.plan", err)
		}
		if uint64(n) != s.Length(i) {
			return PartPlan{}, io.ErrUnexpectedEOF
		}
		p.Hashes = append(p.Hashes, hex.EncodeToString(h.Sum(nil)))
	}
	if hex.EncodeToString(full.Sum(nil)) != s.SHA256 {
		return PartPlan{}, invalid("multipart.plan", "original archive digest changed")
	}
	return p, nil
}

// WritePart writes a deterministic Store ZIP of one verified byte range.
// The caller owns the temporary output; failure never authorizes its use.
func WritePart(ctx context.Context, source *os.File, out io.Writer, plan PartPlan, index uint64) (ArchiveExpectation, error) {
	s := plan.Set
	if source == nil || out == nil || !s.Valid() || uint64(len(plan.Hashes)) != s.Count() || index >= s.Count() || !protocol.ValidDigest(plan.Hashes[index]) {
		return ArchiveExpectation{}, invalid("multipart.write", "invalid part selection")
	}
	h := sha256.New()
	counted := &ctxWriter{ctx: ctx, w: io.MultiWriter(out, h)}
	z := zip.NewWriter(counted)
	w, err := z.CreateHeader(&zip.FileHeader{Name: partPayload, Method: zip.Store})
	if err != nil {
		return ArchiveExpectation{}, err
	}
	raw := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, raw), &contextReader{ctx: ctx, reader: io.NewSectionReader(source, int64(index*s.PayloadBytes), int64(s.Length(index)))})
	if err != nil {
		return ArchiveExpectation{}, diagnostic.Wrap("recovery.multipart.write_payload", err)
	}
	if uint64(n) != s.Length(index) || hex.EncodeToString(raw.Sum(nil)) != plan.Hashes[index] {
		return ArchiveExpectation{}, invalid("multipart.write", "source range changed since verified plan")
	}
	meta, err := z.CreateHeader(&zip.FileHeader{Name: partMetadata, Method: zip.Store})
	if err != nil {
		return ArchiveExpectation{}, err
	}
	if err = json.NewEncoder(meta).Encode(plan.Identity(index)); err != nil {
		return ArchiveExpectation{}, err
	}
	if err = z.Close(); err != nil {
		return ArchiveExpectation{}, diagnostic.Wrap("recovery.multipart.close_zip", err)
	}
	if counted.n > s.MaxPartBytes() {
		return ArchiveExpectation{}, invalid("multipart.write", "complete ZIP exceeds selected part size")
	}
	return ArchiveExpectation{Bytes: &counted.n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

type selectedPart struct {
	path     string
	identity PartIdentity
}

// Read only exact format members, never extract paths. Limit only the
// fixed-schema metadata, not payload bytes or the number of selected parts.
func openPart(ctx context.Context, path string) (*os.File, *zip.File, PartIdentity, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, PartIdentity{}, err
	}
	var id PartIdentity
	fail := func(e error) (*os.File, *zip.File, PartIdentity, error) { f.Close(); return nil, nil, id, e }
	st, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if !st.Mode().IsRegular() {
		return fail(invalid("multipart.input", "select regular ZIP part files"))
	}
	z, err := zip.NewReader(&contextReaderAt{ctx: ctx, reader: f}, st.Size())
	if err != nil {
		return fail(err)
	}
	if len(z.File) != 2 {
		return fail(invalid("multipart.input", "expected exactly two ZIP part members"))
	}
	var payload, meta *zip.File
	for _, m := range z.File {
		if m.Method != zip.Store || !m.Mode().IsRegular() {
			return fail(invalid("multipart.input", "invalid ZIP part member type or method"))
		}
		switch m.Name {
		case partPayload:
			payload = m
		case partMetadata:
			meta = m
		default:
			return fail(invalid("multipart.input", "unexpected ZIP part member"))
		}
	}
	if payload == nil || meta == nil || meta.UncompressedSize64 > partFramingBytes {
		return fail(invalid("multipart.input", "invalid ZIP part metadata"))
	}
	m, err := meta.Open()
	if err != nil {
		return fail(err)
	}
	raw, err := io.ReadAll(io.LimitReader(m, int64(partFramingBytes)+1))
	err = errors.Join(err, m.Close())
	if err != nil {
		return fail(err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&id); err != nil {
		return fail(err)
	}
	var extra any
	if err = d.Decode(&extra); err != io.EOF || !id.valid() || payload.UncompressedSize64 != id.Set.Length(id.Index) {
		return fail(invalid("multipart.input", "invalid part identity or range length"))
	}
	return f, payload, id, nil
}

func copyPart(ctx context.Context, out io.Writer, path string, expected PartIdentity) error {
	f, p, id, err := openPart(ctx, path)
	if err != nil {
		return err
	}
	defer f.Close()
	if id != expected {
		return invalid("multipart.input", "part identity changed")
	}
	body, err := p.Open()
	if err != nil {
		return err
	}
	defer body.Close()
	h := sha256.New()
	reader := &contextReader{ctx: ctx, reader: body}
	n, err := io.CopyN(io.MultiWriter(out, h), reader, int64(id.Set.Length(id.Index)))
	if err != nil {
		return err
	}
	var extra [1]byte
	if _, err := io.ReadFull(reader, extra[:]); err != io.EOF {
		if err != nil {
			return err
		}
		return invalid("multipart.input", "part exceeds expected range")
	}
	if uint64(n) != id.Set.Length(id.Index) || hex.EncodeToString(h.Sum(nil)) != id.SHA256 {
		return invalid("multipart.input", "part payload digest or size mismatch")
	}
	return nil
}

// MergeParts works without the original Controller, catalog, or provider.
// It verifies each selected part, recognizes identical duplicates, reconstructs
// in numeric order and uses the ordinary native verified no-replace publisher.
func MergeParts(ctx context.Context, destination string, paths []string, expected ArchiveExpectation) (ArchiveReceipt, error) {
	if len(paths) == 0 {
		return ArchiveReceipt{}, invalid("multipart.merge", "select all ZIP parts")
	}
	parts := map[uint64]selectedPart{}
	var set PartSet
	for selectedIndex, path := range paths {
		f, _, id, err := openPart(ctx, path)
		if err != nil {
			return ArchiveReceipt{}, diagnostic.Wrap(fmt.Sprintf("recovery.multipart.selected_file_%d", selectedIndex+1), err)
		}
		f.Close()
		if len(parts) == 0 {
			set = id.Set
		}
		if id.Set != set {
			return ArchiveReceipt{}, invalid("multipart.merge", "selected files belong to different backup sets")
		}
		if old, ok := parts[id.Index]; ok {
			if old.identity != id {
				return ArchiveReceipt{}, invalid("multipart.merge", fmt.Sprintf("conflicting duplicate part %d", id.Index+1))
			}
			if err = copyPart(ctx, io.Discard, path, id); err != nil {
				return ArchiveReceipt{}, diagnostic.Wrap("recovery.multipart.duplicate", err)
			}
			continue
		}
		parts[id.Index] = selectedPart{path, id}
	}
	if uint64(len(parts)) != set.Count() {
		// First absent index, without scanning a malicious claimed count.
		var first uint64
		for ; first < uint64(len(parts)); first++ {
			if _, ok := parts[first]; !ok {
				break
			}
		}
		return ArchiveReceipt{}, invalid("multipart.merge", fmt.Sprintf("incomplete set: %d of %d selected; missing part %d", len(parts), set.Count(), first+1))
	}
	if (expected.Bytes != nil && *expected.Bytes != set.Bytes) || (expected.SHA256 != "" && expected.SHA256 != set.SHA256) {
		return ArchiveReceipt{}, invalid("multipart.merge", "backup set differs from independently selected archive identity")
	}
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		var err error
		for i := uint64(0); i < set.Count(); i++ {
			p := parts[i]
			if err = copyPart(ctx, pw, p.path, p.identity); err != nil {
				err = diagnostic.Wrap(fmt.Sprintf("recovery.multipart.part_%d", i+1), err)
				break
			}
		}
		pw.CloseWithError(err)
		done <- err
	}()
	receipt, err := ReceiveArchive(ctx, destination, pr, ArchiveExpectation{Bytes: &set.Bytes, SHA256: set.SHA256}, nil)
	pr.Close()
	copyErr := <-done
	if err != nil {
		return receipt, err
	}
	return receipt, copyErr
}
