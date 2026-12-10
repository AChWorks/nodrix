package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

const bootRecoveryActor = "local-recovery:boot"

func recoverableNetworkResource(v protocol.Resource) bool {
	return v.Engine == "address" || v.Engine == "route"
}

type savedNetworkResource struct {
	key   string
	spec  protocol.Resource
	fence int64
}

// RestoreNetwork repairs only the journal's last verified managed addresses
// and route bindings, in that order, using normal effect admission, claims,
// readback and receipts. Invoke during explicitly enabled boot recovery,
// before starting the API/sync worker and dependent services; the journal's
// exclusive process lock prevents a separate executor running alongside it.
// STL owns its native link restoration. No peer changes, path selection,
// ownership takeover or engine service restart is performed here.
func (j *Journal) RestoreNetwork(ctx context.Context, effectTimeout time.Duration, report func(protocol.Receipt)) error {
	if effectTimeout <= 0 {
		return errors.New("positive restoration effect budget required")
	}
	rows, err := j.db.QueryContext(ctx, "SELECT key,spec,fence FROM resources WHERE managed=1 AND (key LIKE 'address:%' OR key LIKE 'route:%') ORDER BY CASE WHEN key LIKE 'address:%' THEN 0 ELSE 1 END,key")
	if err != nil {
		return err
	}
	var saved []savedNetworkResource
	for rows.Next() {
		var item savedNetworkResource
		var raw []byte
		if err = rows.Scan(&item.key, &raw, &item.fence); err != nil {
			rows.Close()
			return err
		}
		if err = json.Unmarshal(raw, &item.spec); err != nil || item.spec.Key() != item.key || item.spec.Validate() != nil || !recoverableNetworkResource(item.spec) {
			rows.Close()
			return fmt.Errorf("invalid owned network specification: %s", item.key)
		}
		saved = append(saved, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	var failures []error
	for _, item := range saved {
		if err = ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		var nonce [16]byte
		if _, err = rand.Read(nonce[:]); err != nil {
			return errors.Join(append(failures, err)...)
		}
		c := protocol.Command{
			Version: protocol.Version, ID: "boot-" + hex.EncodeToString(nonce[:]), Node: j.node, Epoch: j.epoch,
			Fence: item.fence, Actor: bootRecoveryActor, Action: "ensure", Resource: item.spec,
		}
		effect, cancel := context.WithTimeout(ctx, effectTimeout)
		r, executeErr := j.execute(effect, c, "local", nil, true, false, false, false)
		cancel()
		if executeErr != nil {
			failures = append(failures, fmt.Errorf("%s: %w", item.key, executeErr))
			continue
		}
		if report != nil {
			report(r)
		}
		if r.State != "verified" {
			failures = append(failures, fmt.Errorf("%s: %s: %s", item.key, r.State, r.Detail))
		}
	}
	return errors.Join(failures...)
}
