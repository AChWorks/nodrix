package checkhost

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/evidence"
)

// Default distinct networks per region, subject to provider availability.
const perRegion = 2

type node struct {
	id       string
	location evidence.ProbeLocation
	ip       netip.Addr
}

var (
	nodeID  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}\.node\.check-host\.net$`)
	country = regexp.MustCompile(`^[a-z]{2}$`)
	city    = regexp.MustCompile(`^[\p{L}\p{M}0-9 .,'()-]+$`)
)

func discovered(id string, raw jsontext.Value) (node, bool) {
	var d struct {
		Location []string   `json:"location"`
		IP       netip.Addr `json:"ip"`
		ASN      string     `json:"asn"`
	}
	if !nodeID.MatchString(id) || json.Unmarshal(raw, &d) != nil || !d.IP.IsValid() || len(d.Location) < 3 {
		return node{}, false
	}
	cc, group := strings.ToLower(d.Location[0]), strings.TrimSpace(d.Location[2])
	if !country.MatchString(cc) || !city.MatchString(group) {
		return node{}, false
	}
	asn, err := strconv.ParseUint(strings.TrimPrefix(d.ASN, "AS"), 10, 32)
	if err != nil || asn == 0 {
		return node{}, false
	}
	return node{id: id, ip: d.IP, location: evidence.ProbeLocation{Country: cc, Group: group, ASN: uint32(asn)}}, true
}

// Validate the actual assignment, including the observer identity, against
// discovery. A dropped, substituted or relocated node contributes no evidence.
func (n node) confirmed(raw jsontext.Value) bool {
	var fields []string
	if json.Unmarshal(raw, &fields) != nil || len(fields) < 5 {
		return false
	}
	ip, err := netip.ParseAddr(fields[3])
	return err == nil && ip == n.ip && strings.ToLower(fields[0]) == n.location.Country &&
		strings.TrimSpace(fields[2]) == n.location.Group && fields[4] == "AS"+strconv.FormatUint(uint64(n.location.ASN), 10)
}

func choose(nodes map[string]jsontext.Value, limit int) []node {
	if limit <= 0 {
		limit = perRegion
	}
	var ir, other []node
	outside := map[uint32]bool{}
	for id, raw := range nodes {
		n, ok := discovered(id, raw)
		if !ok {
			continue
		}
		if n.location.Country == "ir" {
			ir = append(ir, n)
		} else {
			other = append(other, n)
			outside[n.location.ASN] = true
		}
	}
	// Prefer Iran-only ASNs first to avoid consuming comparison networks.
	// Within a tier, stable IDs make repeated measurements comparable.
	slices.SortFunc(ir, func(a, b node) int {
		if outside[a.location.ASN] != outside[b.location.ASN] {
			if outside[a.location.ASN] {
				return 1
			}
			return -1
		}
		return strings.Compare(a.id, b.id)
	})
	slices.SortFunc(other, func(a, b node) int { return strings.Compare(a.id, b.id) })
	var selected []node
	seen := map[uint32]bool{}
	for _, region := range [][]node{ir, other} {
		count := 0
		for _, n := range region {
			if !seen[n.location.ASN] {
				selected = append(selected, n)
				seen[n.location.ASN] = true
				count++
				if count == limit {
					break
				}
			}
		}
	}
	return selected
}
