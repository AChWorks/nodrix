package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

const publicTelegramDocumentBytes uint64 = 50_000_000

// Limits describe the selected transport, not the native backup. A custom
// route can explicitly advertise a different upload capability.
func telegramMultipartSizes(d TelegramBackupDestination) (upload, part uint64, err error) {
	upload = d.MaxDocumentBytes
	if upload == 0 {
		upload = recovery.DefaultPartBytes
	}
	part = d.PartBytes
	if part == 0 {
		part = min(recovery.DefaultPartBytes, upload)
	}
	if !recovery.ValidPartSize(part) || part > upload {
		return 0, 0, deliveryInvalid("part_bytes must fit the selected document upload capability and ZIP framing")
	}
	base, _ := url.Parse(d.BaseURL)
	if (d.BaseURL == "" || (base != nil && strings.EqualFold(base.Hostname(), "api.telegram.org"))) && upload > publicTelegramDocumentBytes {
		return 0, 0, deliveryInvalid("public Bot API document upload capability is 50000000 bytes; select a compatible custom route")
	}
	return upload, part, nil
}

// The operation is a logical delivery; each native send has its own
// immutable intent and result. A partial delivery has no single file ID.
type MultipartPartDelivery struct {
	Index      uint64                    `json:"index"`
	Attempt    uint64                    `json:"attempt"`
	Artifact   *BackupArtifact           `json:"artifact,omitempty"`
	Completion *BackupDeliveryCompletion `json:"completion,omitempty"`
	State      string                    `json:"state"`
}

type multipartPartIntent struct {
	DeliveryID string                `json:"delivery_id"`
	Attempt    uint64                `json:"attempt"`
	Delivery   BackupDeliveryIntent  `json:"delivery"`
	Part       recovery.PartIdentity `json:"part"`
}

const partAttemptPrefix = "part-"

func partAttemptName(index, attempt uint64) string {
	return fmt.Sprintf("part-%020d-%020d", index, attempt)
}
func parsePartAttemptName(name string) (index, attempt uint64, ok bool) {
	a, b, found := strings.Cut(strings.TrimPrefix(name, partAttemptPrefix), "-")
	if !found {
		return
	}
	index, e := strconv.ParseUint(a, 10, 64)
	attempt, f := strconv.ParseUint(b, 10, 64)
	return index, attempt, e == nil && f == nil && attempt > 0 && partAttemptName(index, attempt) == name
}

func validMultipartIntent(i *BackupDeliveryIntent) bool {
	return i.Multipart != nil && i.Multipart.Valid() &&
		i.Multipart.Set.Bytes == i.Artifact.Bytes && i.Multipart.Set.SHA256 == i.Artifact.SHA256
}

// Read append-only per-part attempts in order; a gap, contradictory record,
// or admitted send without a trustworthy acknowledgement is never success.
func readMultipartDelivery(root *os.Root, e BackupDeliveryEntry, outerResult bool) BackupDeliveryEntry {
	fail := func(err error) BackupDeliveryEntry {
		e.State = DeliveryRecordInvalid
		e.RecordFailure = backupFailure(err)
		e.Completion = nil
		return e
	}
	if outerResult || !validMultipartIntent(e.Intent) {
		return fail(deliveryInvalid("invalid multipart delivery intent or terminal record"))
	}
	dir, err := root.Open(".")
	if err != nil {
		return fail(err)
	}
	names, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		return fail(err)
	}
	sort.Slice(names, func(i, j int) bool { return names[i].Name() < names[j].Name() })
	var index, attempt uint64
	var previous *MultipartPartDelivery
	seenMessages := map[[2]int64]bool{}
	seenFiles := map[string]bool{}
	at := e.Intent.At
	for _, n := range names {
		if !strings.HasPrefix(n.Name(), partAttemptPrefix) {
			continue
		}
		i, a, ok := parsePartAttemptName(n.Name())
		if !ok || !n.IsDir() || i >= e.Intent.Multipart.Set.Count() || i != index || a != attempt+1 {
			return fail(deliveryInvalid("invalid multipart attempt sequence"))
		}
		if previous != nil && previous.State != DeliveryNotStarted && previous.State != DeliveryRejected {
			return fail(deliveryInvalid("multipart attempt followed an unresolved effect"))
		}
		r, err := root.OpenRoot(n.Name())
		if err != nil {
			return fail(err)
		}
		p, err := readMultipartPart(r, e.Intent, i, a)
		r.Close()
		if err != nil {
			return fail(err)
		}
		e.Parts = append(e.Parts, p)
		attempt = a
		if p.Completion != nil {
			at = p.Completion.At
		}
		if p.State == DeliveryDelivered {
			receipt := p.Completion.Receipt
			key := [2]int64{receipt.ChatID, receipt.MessageID}
			if seenMessages[key] || seenFiles[receipt.FileUniqueID] {
				return fail(deliveryInvalid("duplicate acknowledgement across distinct ZIP parts"))
			}
			seenMessages[key] = true
			seenFiles[receipt.FileUniqueID] = true
			index++
			attempt = 0
			previous = nil
		} else {
			previous = &p
		}
	}
	e.DeliveredParts = index
	e.Completion = &BackupDeliveryCompletion{ID: e.ID, At: at, State: DeliveryNotStarted, Failure: &BackupFailure{Stage: "recovery.multipart.remaining", Class: "incomplete"}}
	if index == e.Intent.Multipart.Set.Count() {
		e.Completion.State = DeliveryDelivered
		e.Completion.Failure = nil
	} else if previous != nil {
		e.Completion.State = previous.State
		if previous.Completion != nil {
			e.Completion.At = previous.Completion.At
			e.Completion.HTTPStatus = previous.Completion.HTTPStatus
			e.Completion.ErrorCode = previous.Completion.ErrorCode
			e.Completion.RetryAfter = previous.Completion.RetryAfter
			e.Completion.Failure = previous.Completion.Failure
		}
	}
	e.State = e.Completion.State
	return e
}

func readMultipartPart(root *os.Root, outer *BackupDeliveryIntent, index, attempt uint64) (p MultipartPartDelivery, err error) {
	p = MultipartPartDelivery{Index: index, Attempt: attempt, State: DeliveryNotStarted}
	var start RecoveryOperationStart
	ok, err := readRecoveryOperationEvent(root, recoveryOperationStart, &start)
	if err != nil {
		return p, err
	}
	if !ok {
		// No synced start/intent can have admitted an effect. Do not
		// infer that from a missing start if later evidence exists.
		for _, name := range []string{deliveryIntentMember, recoveryOperationResult} {
			if _, e := root.Lstat(name); !errors.Is(e, os.ErrNotExist) {
				return p, deliveryInvalid("multipart attempt lacks start evidence")
			}
		}
		return p, nil
	}
	if start.Version != recoveryOperationVersion || !diagnostic.ValidRequestID(start.ID) || start.CreatedAt.IsZero() {
		return p, deliveryInvalid("invalid part attempt start")
	}
	var c BackupDeliveryCompletion
	completed, err := readRecoveryOperationEvent(root, recoveryOperationResult, &c)
	if err != nil {
		return p, err
	}
	var record multipartPartIntent
	admitted, err := readRecoveryOperationEvent(root, deliveryIntentMember, &record)
	intent := record.Delivery
	if err != nil {
		return p, err
	}
	var ip *BackupDeliveryIntent
	if admitted {
		a := intent.Artifact
		original := outer.Artifact
		original.Bytes = a.Bytes
		original.SHA256 = a.SHA256
		if record.DeliveryID != outer.ID || record.Attempt != attempt || record.Part != outer.Multipart.Identity(index) || !validDeliveryIntent(intent, outer.BackupID, start.ID) || intent.Multipart != nil ||
			!sameTelegramDestination(intent.Destination, outer.Destination) || intent.CaptionLanguage != outer.CaptionLanguage || a != original ||
			a.Bytes < outer.Multipart.Set.Length(index) || a.Bytes > outer.Multipart.Set.MaxPartBytes() {
			return p, deliveryInvalid("invalid part admission")
		}
		ip = &intent
		p.Artifact = &a
		p.State = DeliveryOutcomeUnknown
	}
	if completed {
		if !validDeliveryCompletion(c, start.ID, ip) {
			return p, deliveryInvalid("invalid part completion")
		}
		p.Completion = &c
		p.State = c.State
	}
	return p, nil
}

// Serialize cooperative multipart operations on the protected backup
// directory itself. No lock file or global queue, and no lock survives a
// process crash. Existing explicit single-file semantics are unchanged.
func lockMultipart(backup *os.Root) (*os.File, error) {
	f, err := backup.Open(".")
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, diagnostic.WithDetail("recovery.multipart.lock", "conflict", "another multipart delivery is running for this backup", err)
	}
	return f, nil
}

// Execute only known unfinished parts, using the same verified immutable
// original and destination. The protected operation directory owns all
// admission/ack evidence; there is no mutable progress cursor to lose.
type multipartExecutionObservation struct {
	Part    *MultipartPartDelivery
	Failure *BackupFailure
}

func (o multipartExecutionObservation) apply(e BackupDeliveryEntry) BackupDeliveryEntry {
	e.ObservedPart = o.Part
	if e.RecordFailure == nil {
		e.RecordFailure = o.Failure
	}
	return e
}

func runMultipartDelivery(ctx context.Context, j *recoveryOperationJournal, e BackupDeliveryEntry, source *os.File, endpoint string, client *http.Client) (observation multipartExecutionObservation, err error) {
	if e.Intent == nil || !validMultipartIntent(e.Intent) || e.RecordFailure != nil || e.SelectionFailure != nil {
		return observation, deliveryInvalid("invalid multipart operation record")
	}
	plan := *e.Intent.Multipart
	if e.State != DeliveryNotStarted && e.State != DeliveryRejected && e.State != DeliveryDelivered {
		return observation, deliveryInvalid("multipart delivery has an unresolved send; inspect it before deliberate resend")
	}
	seenMessages := map[[2]int64]bool{}
	seenFiles := map[string]bool{}
	for _, p := range e.Parts {
		if p.State == DeliveryDelivered {
			r := p.Completion.Receipt
			seenMessages[[2]int64{r.ChatID, r.MessageID}] = true
			seenFiles[r.FileUniqueID] = true
		}
	}
	index := e.DeliveredParts
	var attempt uint64 = 1
	if len(e.Parts) > 0 {
		last := e.Parts[len(e.Parts)-1]
		if last.Index == index {
			attempt = last.Attempt + 1
		}
	}
	for ; index < plan.Set.Count(); index++ {
		if err := ctx.Err(); err != nil {
			return observation, err
		}
		err := func() error {
			id := diagnostic.NewRequestID()
			pj, err := createRecoveryOperationJournalAt(j.root, partAttemptName(index, attempt), id)
			if err != nil {
				return err
			}
			defer pj.root.Close()
			res := telegramDeliveryResult{State: DeliveryNotStarted}
			var partArtifact *BackupArtifact
			executionErr := func() error {
				// One unlinked temporary file at a time, automatically reclaimed
				// on process loss. Never stage a second complete backup.
				tmp, err := os.CreateTemp("", "nodrix-backup-part-")
				if err != nil {
					return diagnostic.Wrap("recovery.multipart.create_part", err)
				}
				defer tmp.Close()
				if err = os.Remove(tmp.Name()); err != nil {
					return diagnostic.Wrap("recovery.multipart.unlink_part", err)
				}
				part, err := recovery.WritePart(ctx, source, tmp, plan, index)
				if err != nil {
					return err
				}
				a := e.Intent.Artifact
				a.Bytes = *part.Bytes
				a.SHA256 = part.SHA256
				partArtifact = &a
				intent := BackupDeliveryIntent{ID: id, BackupID: e.BackupID, At: time.Now().UTC(), Artifact: a, Destination: e.Intent.Destination, CaptionLanguage: e.Intent.CaptionLanguage}
				if err = pj.publish(deliveryIntentMember, multipartPartIntent{DeliveryID: e.ID, Attempt: attempt, Delivery: intent, Part: plan.Identity(index)}); err != nil {
					return err
				}
				name := fmt.Sprintf("nodrix-%s-%s-part-%03d-of-%03d.zip", e.BackupID, plan.Set.SHA256[:12], index+1, plan.Set.Count())
				res, err = sendTelegramBackup(ctx, client, endpoint, e.Intent.Destination, tmp, a, name, backupCaption(*e.Intent, index))
				if err == nil && res.State == DeliveryDelivered {
					r := res.Receipt
					key := [2]int64{r.ChatID, r.MessageID}
					if seenMessages[key] || seenFiles[r.FileUniqueID] {
						res.State = DeliveryOutcomeUnknown
						res.Receipt = nil
						return telegramFailure("multipart_acknowledgement", "delivery_unknown", "provider repeated an acknowledgement for a different ZIP part; inspect before retrying", errors.New("conflicting part receipt"))
					}
					seenMessages[key] = true
					seenFiles[r.FileUniqueID] = true
				}
				return err
			}()
			completion := BackupDeliveryCompletion{ID: id, At: time.Now().UTC(), State: res.State, HTTPStatus: res.HTTPStatus,
				ErrorCode: res.ErrorCode, RetryAfter: res.RetryAfter, Receipt: res.Receipt, Failure: backupFailure(executionErr)}
			recordErr := pj.publish(recoveryOperationResult, completion)
			if recordErr != nil {
				observation = multipartExecutionObservation{
					Part:    &MultipartPartDelivery{Index: index, Attempt: attempt, Artifact: partArtifact, State: res.State, Completion: &completion},
					Failure: backupFailure(recordErr),
				}
			}
			return errors.Join(executionErr, recordErr)
		}()
		if err != nil {
			return observation, err
		}
		attempt = 1
	}
	return observation, nil
}

// ResumeMultipartBackupDelivery is an explicit local management operation.
// Known acknowledged parts are retained; an uncertain admission is never
// automatically replayed. A deliberate new delivery remains available.
func ResumeMultipartBackupDelivery(ctx context.Context, catalog, backupID, deliveryID string, d TelegramBackupDestination, client *http.Client) (BackupDeliveryEntry, error) {
	return resumeMultipartBackupDelivery(ctx, catalog, backupID, deliveryID, d, client, nil)
}

// ResumeSelectedMultipartBackupDelivery preserves explicit generation
// attribution. Legacy unattributed attempts still use native destination
// evidence; independently chosen CLI resume remains available.
func ResumeSelectedMultipartBackupDelivery(ctx context.Context, catalog, backupID, deliveryID string, p BackupDeliveryPolicy, client *http.Client) (BackupDeliveryEntry, error) {
	selection, err := p.Selection()
	if err != nil {
		return BackupDeliveryEntry{}, err
	}
	if p.Catalog != catalog {
		return BackupDeliveryEntry{}, deliveryInvalid("selected delivery catalog differs")
	}
	return resumeMultipartBackupDelivery(ctx, catalog, backupID, deliveryID, p.Destination, client, &configuredDeliveryAdmission{Selection: selection})
}
func resumeMultipartBackupDelivery(ctx context.Context, catalog, backupID, deliveryID string, d TelegramBackupDestination, client *http.Client, admitted *configuredDeliveryAdmission) (BackupDeliveryEntry, error) {
	if catalog == "" || !diagnostic.ValidRequestID(deliveryID) {
		return BackupDeliveryEntry{}, deliveryInvalid("select a catalog and multipart delivery ID")
	}
	root, err := os.OpenRoot(catalog)
	if err != nil {
		return BackupDeliveryEntry{}, err
	}
	defer root.Close()
	backup, err := openBackupDirectory(root, backupID)
	if err != nil {
		return BackupDeliveryEntry{}, err
	}
	defer backup.Close()
	lock, err := lockMultipart(backup)
	if err != nil {
		return BackupDeliveryEntry{}, err
	}
	defer lock.Close()
	name := deliveryPrefix + deliveryID
	info, err := backup.Lstat(name)
	if err != nil {
		return BackupDeliveryEntry{}, err
	}
	if !info.IsDir() {
		return BackupDeliveryEntry{}, deliveryInvalid("invalid multipart delivery directory")
	}
	r, err := backup.OpenRoot(name)
	if err != nil {
		return BackupDeliveryEntry{}, err
	}
	defer r.Close()
	e := readBackupDelivery(r, backupID, deliveryID)
	if e.Intent == nil || e.Intent.Multipart == nil || e.RecordFailure != nil || e.SelectionFailure != nil {
		return e, deliveryInvalid("select a valid multipart delivery")
	}
	if e.State != DeliveryNotStarted && e.State != DeliveryRejected && e.State != DeliveryDelivered {
		return e, deliveryInvalid("multipart delivery is unresolved; inspect before resend")
	}
	endpoint, dest, err := telegramRequestDestination(d)
	if err != nil {
		return e, err
	}
	upload, _, err := telegramMultipartSizes(d)
	if err != nil {
		return e, err
	}
	if !sameTelegramDestination(dest, e.Intent.Destination) || e.Intent.Multipart.Set.MaxPartBytes() > upload {
		return e, deliveryInvalid("selected destination or document capability differs from the multipart delivery")
	}
	if admitted != nil {
		if admitted.ScheduleID == "" {
			if e.Selection != nil && !sameBackupDeliverySelection(*e.Selection, admitted.Selection) {
				return e, deliveryInvalid("configured destination generation differs from the saved multipart selection")
			}
		} else if !deliveryRelevant(e, admitted.Selection, admitted.Artifact) || e.Intent.Artifact != admitted.Artifact {
			return e, deliveryInvalid("scheduled multipart selection changed")
		}
	}
	if e.State == DeliveryDelivered {
		return e, nil
	}
	if retryAfterPending(e.Completion, time.Now()) {
		return e, deliveryInvalid("provider retry-after has not elapsed")
	}
	source, entry, a, err := openBackupArchive(ctx, backup, backupID)
	if err != nil {
		return e, err
	}
	defer source.Close()
	if a != e.Intent.Artifact || (admitted != nil && admitted.ScheduleID != "" && !scheduledDeliveryMatches(entry, admitted.ScheduleID, admitted.Selection)) {
		return e, deliveryInvalid("selected backup or schedule differs")
	}
	plan, err := recovery.PlanParts(ctx, source, a.Bytes, a.SHA256, e.Intent.Multipart.Set.MaxPartBytes())
	if err != nil {
		return e, err
	}
	if !reflect.DeepEqual(plan, *e.Intent.Multipart) {
		return e, deliveryInvalid("verified part plan differs from saved intent")
	}
	observation, err := runMultipartDelivery(ctx, &recoveryOperationJournal{root: r}, e, source, endpoint, client)
	return observation.apply(readBackupDelivery(r, backupID, deliveryID)), err
}
