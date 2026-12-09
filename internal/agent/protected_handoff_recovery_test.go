package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func TestProtectedHandoffOfflineRecovery(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	reg := handoffFixtureRegistry()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	openAt := func(path, node string) *Journal {
		t.Helper()
		must(os.MkdirAll(filepath.Dir(path), 0700))
		j, err := Open(ctx, path, node, "epoch-a", reg)
		must(err)
		return j
	}
	ap := filepath.Join(root, "a", "journal.db")
	bp := filepath.Join(root, "b", "custom.db")
	a, b := openAt(ap, "a"), openAt(bp, "b")
	defer func() {
		if a != nil {
			a.Close()
		}
		if b != nil {
			b.Close()
		}
	}()
	k, err := b.handoffKey(ctx)
	must(err)
	const linkID = "lnk_11111111111111111111111111111111"
	makeTask := func(id string) (protocol.HandoffTask, []byte) {
		t.Helper()
		sel := protocol.HandoffSelection{ID: id, Sender: "a", Recipient: "b", Mode: "wireguard", LinkID: linkID}
		data := fixtureHandoff(t, sel.Mode, linkID)
		source := filepath.Join(root, id+".offer")
		must(os.WriteFile(source, data, 0600))
		_, err := a.StageHandoffSource(ctx, HandoffSourceSelection{sel, source})
		must(err)
		task := protocol.HandoffTask{Intent: protocol.HandoffIntent{HandoffSelection: sel, Epoch: "epoch-a", Actor: "local-uid:0"}, RecipientKey: k.PublicKey().Bytes()}
		env, err := a.sealHandoff(ctx, task)
		must(err)
		task.Envelope = &env
		return task, data
	}
	first, data := makeTask("first")
	receipt, err := b.openHandoff(ctx, first, k)
	must(err)
	pending, pendingData := makeTask("pending")
	// Preserve private interrupted-publication evidence, including an
	// empty directory and an empty file, rather than guessing recovery.
	partial := filepath.Join(bp+".handoffs", ".interrupted.partial")
	must(os.Mkdir(partial, 0700))
	must(os.WriteFile(filepath.Join(partial, "empty"), nil, 0600))
	must(os.Mkdir(filepath.Join(partial, "empty-dir"), 0700))
	archive := filepath.Join(root, "backup")
	if _, err := BackupOfflineState(ctx, bp, "b", "epoch-a", archive); err == nil {
		t.Fatal("captured active Agent")
	}
	b.Close()
	b = nil
	if _, err := BackupOfflineState(ctx, bp, "b", "epoch-a", filepath.Join(partial, "nested")); err == nil {
		t.Fatal("backup published inside its own source")
	}
	m, err := BackupOfflineState(ctx, bp, "b", "epoch-a", archive)
	must(err)
	if m.Version != 2 || len(m.LocalHandoffDirectories) == 0 {
		t.Fatal("local handoff state omitted")
	}
	must(recovery.CheckAgentStateSnapshotLayout(ctx, archive, m))
	private := filepath.Join(archive, recovery.AgentHandoffMember)
	if _, err := os.Stat(filepath.Join(private, ".interrupted.partial", "empty-dir")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(private, ".interrupted.partial", "empty")); err != nil {
		t.Fatal(err)
	}
	// A local-only artifact is not the transferable writer admission
	// snapshot. Never stage its secrets in the Controller's consumer.
	forbidden := filepath.Join(root, "writer-local")
	if _, err := StageWriterHandover(ctx, archive, forbidden, m); err == nil {
		t.Fatal("private artifact admitted as writer transfer")
	}
	requireAbsent(t, forbidden)
	if err := StageOfflineState(ctx, archive, filepath.Join(private, "nested"), m); err == nil {
		t.Fatal("stage published inside source state")
	}
	dest := filepath.Join(root, "restored")
	must(StageOfflineState(ctx, archive, dest, m))
	restored := openAt(filepath.Join(dest, recovery.AgentJournalMember), "b")
	defer func() {
		if restored != nil {
			restored.Close()
		}
	}()
	key, err := restored.handoffKey(ctx)
	must(err)
	if !key.Equal(k) {
		t.Fatal("receiving key replaced")
	}
	original, err := restored.receivedHandoffOriginal(ctx, receipt)
	must(err)
	if !bytes.Equal(original, data) {
		t.Fatal("exact original not restored")
	}
	clear(original)
	replay, err := restored.openHandoff(ctx, first, key)
	must(err)
	if replay != receipt {
		t.Fatal("receipt changed on replay")
	}
	newReceipt, err := restored.openHandoff(ctx, pending, key)
	must(err)
	original, err = restored.receivedHandoffOriginal(ctx, newReceipt)
	must(err)
	if !bytes.Equal(original, pendingData) {
		t.Fatal("pending envelope did not survive recovery")
	}
	clear(original)
	restored.Close()
	restored = nil
	// The sender's selected external original is not implicitly copied.
	// Preserve the local selection and continue using that same file.
	a.Close()
	a = nil
	senderArchive := filepath.Join(root, "sender-backup")
	sender, err := BackupOfflineState(ctx, ap, "a", "epoch-a", senderArchive)
	must(err)
	if sender.Version != 2 {
		t.Fatal("sender selection missing from local backup")
	}
	senderDest := filepath.Join(root, "sender-restored")
	must(StageOfflineState(ctx, senderArchive, senderDest, sender))
	a = openAt(filepath.Join(senderDest, recovery.AgentJournalMember), "a")
	originalSelection, err := a.readHandoffSource(first.Intent.ID)
	must(err)
	if originalSelection.Path != filepath.Join(root, "first.offer") || originalSelection.Digest != protocol.Digest(data) {
		t.Fatal("external original selection changed")
	}
	for _, c := range sender.Components {
		if c.SHA256 == protocol.Digest(data) {
			t.Fatal("external original implicitly copied")
		}
	}
	first.Envelope = nil
	_, err = a.sealHandoff(ctx, first)
	must(err)
	// A new capture for a writer transition is still SQLite-only.
	next := protocol.Digest([]byte("new-writer"))
	migration := filepath.Join(root, "migration")
	_, transfer, err := BindAndBackupWriterGeneration(ctx, bp, "b", "epoch-a", migration, "", next)
	must(err)
	if transfer.Version != 1 || len(transfer.LocalHandoffDirectories) != 0 {
		t.Fatal("writer transfer contains local private material")
	}
	requireAbsent(t, filepath.Join(migration, recovery.AgentHandoffMember))
	_, err = StageWriterHandover(ctx, migration, filepath.Join(root, "migration-stage"), transfer)
	must(err)
	// Tampering with local snapshot material must not publish a restore.
	offer := filepath.Join(private, "received", "first", "offer")
	must(os.WriteFile(offer, []byte("changed"), 0600))
	failed := filepath.Join(root, "failed")
	if err := StageOfflineState(ctx, archive, failed, m); err == nil {
		t.Fatal("changed private material accepted")
	}
	requireAbsent(t, failed)
	must(os.WriteFile(offer, data, 0600))
	extra := filepath.Join(private, "unexpected")
	must(os.Mkdir(extra, 0700))
	if err := StageOfflineState(ctx, archive, failed, m); err == nil {
		t.Fatal("unexpected private layout accepted")
	}
	requireAbsent(t, failed)
	must(os.Remove(extra))
	must(os.Remove(offer))
	if err := StageOfflineState(ctx, archive, failed, m); err == nil {
		t.Fatal("missing original accepted")
	}
	requireAbsent(t, failed)
	must(os.Symlink(filepath.Join(root, "first.offer"), offer))
	if err := StageOfflineState(ctx, archive, failed, m); err == nil {
		t.Fatal("symlink substituted for protected original")
	}
	requireAbsent(t, failed)
	t.Log("PROTECTED_HANDOFF_OFFLINE_RECOVERY_PASS same receiving key, original receipt/replay, pending envelope, private layout and separate SQLite-only migration")
}
