package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// LogicalAddress manages a single stable /32 on the native loopback
// interface. The Journal supplies ownership; native address attributes alone
// cannot identify the process which first installed an identical address.
type LogicalAddress struct {
	IP    string
	runIP func(context.Context, ...string) ([]byte, error)
}

func (a LogicalAddress) ip(ctx context.Context, args ...string) ([]byte, error) {
	if a.runIP != nil {
		return a.runIP(ctx, args...)
	}
	return nativeIP(ctx, a.IP, args...)
}

func nativeIP(ctx context.Context, binary string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, binary, args...).Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil, fmt.Errorf("native ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(exit.Stderr)))
		}
		return nil, fmt.Errorf("native ip %s: %w", strings.Join(args, " "), err)
	}
	return out, nil
}

type addressRow struct {
	Name      string   `json:"ifname"`
	Flags     []string `json:"flags"`
	Addresses []struct {
		Family     string `json:"family"`
		Local      string `json:"local"`
		Prefix     int    `json:"prefixlen"`
		Scope      string `json:"scope"`
		Label      string `json:"label"`
		Valid      uint64 `json:"valid_life_time"`
		Preferred  uint64 `json:"preferred_life_time"`
		Dynamic    bool   `json:"dynamic"`
		Secondary  bool   `json:"secondary"`
		Tentative  bool   `json:"tentative"`
		Dadfailed  bool   `json:"dadfailed"`
		Deprecated bool   `json:"deprecated"`
		Peer       string `json:"peer"`
		Broadcast  string `json:"broadcast"`
	} `json:"addr_info"`
}

// Decode the same native inventory for identity inspection and capability
// discovery. A successful command with an ambiguous loopback is not evidence.
func decodeAddressInventory(raw []byte) ([]addressRow, error) {
	var rows []addressRow
	if err := json.Unmarshal(raw, &rows); err != nil || rows == nil {
		return nil, errors.New("invalid native address inventory")
	}
	loopback := 0
	for _, row := range rows {
		if row.Name == "" {
			return nil, errors.New("missing native interface identity")
		}
		if row.Name == "lo" && slices.Contains(row.Flags, "LOOPBACK") {
			loopback++
		}
	}
	if loopback != 1 {
		return nil, errors.New("cannot verify native loopback identity")
	}
	return rows, nil
}

// Inspect every interface, not only lo: the same address on a different
// device or duplicate address must not be treated as a free slot.
func addressInventory(raw []byte, ip string) (Observation, bool, error) {
	rows, err := decodeAddressInventory(raw)
	if err != nil {
		return Observation{}, false, err
	}
	matches := 0
	exact, usable := false, false
	for _, row := range rows {
		for _, v := range row.Addresses {
			if v.Family != "inet" || v.Local != ip {
				continue
			}
			matches++
			usable = row.Name == "lo" && slices.Contains(row.Flags, "LOOPBACK") && v.Prefix == 32 && v.Peer == ""
			exact = usable && v.Scope == "global" &&
				v.Label == "lo" && !v.Dynamic && !v.Secondary && v.Peer == "" && v.Broadcast == "" &&
				v.Valid == 4294967295 && v.Preferred == 4294967295
		}
	}
	if matches == 0 {
		return Observation{Exact: true, Detail: "logical address absent on all interfaces"}, false, nil
	}
	if matches == 1 && exact {
		return Observation{Present: true, Exact: true, Owned: true, Detail: "exact permanent logical loopback /32; service reachability not measured"}, true, nil
	}
	return Observation{Present: true, Detail: "address already assigned with different or ambiguous native attributes"}, matches == 1 && usable, nil
}

func (a LogicalAddress) Inspect(ctx context.Context, v protocol.Resource) (Observation, error) {
	if v.Engine != "address" || v.Validate() != nil {
		return Observation{}, errors.New("invalid logical address")
	}
	out, err := a.ip(ctx, "-j", "-4", "address", "show")
	if err != nil {
		return Observation{}, err
	}
	o, _, err := addressInventory(out, v.Address.IP)
	return o, err
}

func (a LogicalAddress) Ensure(ctx context.Context, v protocol.Resource) error {
	o, err := a.Inspect(ctx, v)
	if err != nil {
		return NoEffect(err)
	}
	if o.Present || !o.Exact {
		return NoEffect(ErrForeign)
	}
	// Assigning a local address changes local-table precedence. Do not
	// silently shadow an existing explicit host route to that address.
	out, err := a.ip(ctx, "-j", "-d", "-N", "-4", "route", "show", "table", "all", "exact", v.Address.IP+"/32")
	if err != nil {
		return NoEffect(err)
	}
	var existing []json.RawMessage
	if err = json.Unmarshal(out, &existing); err != nil || existing == nil {
		return NoEffect(errors.New("invalid exact host-route inventory"))
	}
	if len(existing) != 0 {
		return NoEffect(errors.New("logical address would shadow an existing native host route"))
	}
	// Exclusive add, never replace an address.
	_, err = a.ip(ctx, "-4", "address", "add", v.Address.IP+"/32", "dev", "lo", "scope", "global")
	return err
}

// A native address deletion may remove routes with that preferred source.
// Preserve every explicit dependent route; only the expected kernel-owned
// local /32 entry may disappear with the address.
func preflightAddressRoutes(raw []byte, ip string) error {
	var rows []struct {
		Type     string `json:"type"`
		Dst      string `json:"dst"`
		Dev      string `json:"dev"`
		Protocol string `json:"protocol"`
		Scope    string `json:"scope"`
		Source   string `json:"prefsrc"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil || rows == nil {
		return errors.New("invalid dependent route inventory")
	}
	for _, row := range rows {
		if row.Source != ip {
			continue
		}
		dst, host := hostDestination(row.Dst)
		if host && dst.String() == ip && row.Type == "2" && row.Dev == "lo" && row.Protocol == "2" && row.Scope == "254" {
			continue
		}
		return fmt.Errorf("logical address still used by native route %q", row.Dst)
	}
	return nil
}

func (a LogicalAddress) Remove(ctx context.Context, v protocol.Resource) error {
	o, err := a.Inspect(ctx, v)
	if err != nil || !o.Present {
		return NoEffect(err)
	}
	if !o.Exact || !o.Owned {
		return NoEffect(ErrForeign)
	}
	out, err := a.ip(ctx, "-j", "-d", "-N", "-4", "route", "show", "table", "all")
	if err != nil {
		return NoEffect(err)
	}
	if err = preflightAddressRoutes(out, v.Address.IP); err != nil {
		return NoEffect(err)
	}
	_, err = a.ip(ctx, "-4", "address", "del", v.Address.IP+"/32", "dev", "lo", "scope", "global")
	return err
}

func (a LogicalAddress) Claims(v protocol.Resource) []string {
	return []string{LocalAddressClaim(v.Address.IP)}
}

// LocalAddressClaim identifies an IPv4 allocation in the native namespace.
func LocalAddressClaim(ip string) string { return "local-address:ipv4:" + ip }
