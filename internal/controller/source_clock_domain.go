package controller

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
)

type sourceClockDomain struct {
	boot    string
	seconds int64
	nanos   uint32
}

// Native procfs reports boottime as seconds and unsigned nanoseconds.
// timens_offsets describes time_for_children, not necessarily the
// current thread's namespace. Do not use it unless both are the same.
// The kernel freezes offsets after entry. Equal offsets in different
// namespaces on the same kernel boot refer to the same elapsed clock.
// https://man7.org/linux/man-pages/man7/time_namespaces.7.html
func localSourceClockDomain() (sourceClockDomain, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	current, err := os.Readlink("/proc/thread-self/ns/time")
	if err != nil {
		return sourceClockDomain{}, diagnostic.Wrap("source_clock.current_namespace", err)
	}
	// The offsets file is exposed on the process directory, not on
	// every task directory. Match the current thread to the leader and
	// the leader's child namespace before interpreting those offsets.
	leader, err := os.Readlink("/proc/self/ns/time")
	if err != nil {
		return sourceClockDomain{}, diagnostic.Wrap("source_clock.leader_namespace", err)
	}
	children, err := os.Readlink("/proc/self/ns/time_for_children")
	if err != nil {
		return sourceClockDomain{}, diagnostic.Wrap("source_clock.children_namespace", err)
	}
	if current == "" || current != leader || leader != children {
		return sourceClockDomain{}, diagnostic.Known("source_clock.namespace", "unqualified", errors.New("current, leader and child time namespaces do not match"))
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return sourceClockDomain{}, diagnostic.Wrap("source_clock.boot", err)
	}
	offsets, err := os.ReadFile("/proc/self/timens_offsets")
	if err != nil {
		return sourceClockDomain{}, diagnostic.Wrap("source_clock.offsets", err)
	}
	d, err := parseSourceClockDomain(string(boot), string(offsets))
	if err != nil {
		return sourceClockDomain{}, diagnostic.Known("source_clock.parse_domain", "unqualified", err)
	}
	return d, nil
}

func parseSourceClockDomain(boot, offsets string) (sourceClockDomain, error) {
	bad := errors.New("unqualified Linux boot identity or boottime offset")
	boot = strings.TrimSpace(boot)
	if len(boot) != 36 || boot[8] != '-' || boot[13] != '-' || boot[18] != '-' || boot[23] != '-' {
		return sourceClockDomain{}, bad
	}
	plain := strings.ReplaceAll(boot, "-", "")
	if raw, err := hex.DecodeString(plain); err != nil || len(raw) != 16 || plain == strings.Repeat("0", 32) {
		return sourceClockDomain{}, bad
	}
	d := sourceClockDomain{boot: strings.ToLower(boot)}
	found := false
	for _, line := range strings.Split(offsets, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "boottime" {
			continue
		}
		if found || len(f) != 3 {
			return sourceClockDomain{}, bad
		}
		sec, err := strconv.ParseInt(f[1], 10, 64)
		ns, nsErr := strconv.ParseUint(f[2], 10, 32)
		if err != nil || nsErr != nil || ns >= 1_000_000_000 {
			return sourceClockDomain{}, bad
		}
		d.seconds, d.nanos, found = sec, uint32(ns), true
	}
	if !found {
		return sourceClockDomain{}, bad
	}
	return d, nil
}

// Keep the same wire token and independent poll/receipt MAC domains.
// Derive a distinct key from the persisted advisory seed for this epoch
// and native clock; another boot/offset/epoch cannot verify old tokens.
// No boot ID, namespace identity, or seed is sent to the Agent.
func domainSourceClock(seed []byte, epoch string, domain sourceClockDomain) (*sourceClock, error) {
	if len(seed) != sha256.Size || domain.boot == "" {
		return nil, errors.New("advisory source clock seed or domain unqualified")
	}
	c := &sourceClock{now: evidence.BootTimeNS}
	h := hmac.New(sha256.New, seed)
	fmt.Fprintf(h, "nodrix-source-clock-domain-v1\x00%s\x00%s\x00%d\x00%d", epoch, domain.boot, domain.seconds, domain.nanos)
	copy(c.key[:], h.Sum(nil))
	return c, nil
}

// A single nullable value on the existing Controller identity. PostgreSQL
// core v4 UUIDs each have 122 strong random bits; two binary UUIDs supply
// 244 bits without a pgcrypto extension or sending a secret as a logged
// SQL bind parameter. No query or write is added to the poll/intake path.
// A concurrent initializer obtains the same committed seed; never replace
// existing data, including an invalid non-NULL seed. Read before acquiring
// the row lock so ordinary Store reopen does not rewrite the singleton.
func (s *Store) loadSourceClockSeed(ctx context.Context) ([]byte, error) {
	var seed []byte
	if err := s.db.QueryRow(ctx, "SELECT source_clock_seed FROM controller_identity WHERE singleton AND epoch=$1", s.epoch).Scan(&seed); err != nil {
		return nil, diagnostic.Wrap("source_clock.read_seed", err)
	}
	if seed != nil {
		return seed, nil
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, diagnostic.Wrap("source_clock.begin_seed", err)
	}
	defer tx.Rollback(ctx)
	if err = requireDurableCommit(ctx, tx); err != nil {
		return nil, diagnostic.Wrap("source_clock.seed_durability", err)
	}
	if err = tx.QueryRow(ctx, `UPDATE controller_identity
SET source_clock_seed=COALESCE(source_clock_seed,pg_catalog.uuid_send(pg_catalog.gen_random_uuid()) || pg_catalog.uuid_send(pg_catalog.gen_random_uuid()))
WHERE singleton AND epoch=$1 RETURNING source_clock_seed`, s.epoch).Scan(&seed); err != nil {
		return nil, diagnostic.Wrap("source_clock.initialize_seed", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, diagnostic.Wrap("source_clock.commit_seed", err)
	}
	return seed, nil
}

func (s *Store) openSourceClock(ctx context.Context) *sourceClock {
	domain, err := localSourceClockDomain()
	if err == nil {
		var seed []byte
		seed, err = s.loadSourceClockSeed(ctx)
		if err == nil {
			var clock *sourceClock
			scope := s.epoch
			if s.writerGeneration != "" {
				scope += "\x00" + s.writerGeneration
			}
			clock, err = domainSourceClock(seed, scope, domain)
			clear(seed)
			if err == nil {
				return clock
			}
			err = diagnostic.Known("source_clock.derive_key", "unqualified", err)
		}
	}
	// Optional proof must not disable Controller management on older
	// compatible hosts/databases or a failed/uncertain initialization.
	// The prior process-local behavior is a conservative fallback.
	slog.WarnContext(ctx, "persistent source clock proof unavailable; using Store-local proof", append([]any{"component", "controller", "epoch", s.epoch}, diagnostic.Describe(err).Attrs()...)...)
	return newSourceClock()
}
