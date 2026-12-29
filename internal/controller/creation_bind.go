package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

var errCreationBindSelection = errors.New("overlapping selected local bind claims")

// Bind findings refer exclusively to the selected native resource. The
// other managed resource may be outside the caller's read scope; do not
// disclose its identity, specification, credentials or runtime details.
type CreationBindFinding struct {
	Node     string `json:"node"`
	Stage    string `json:"stage"`
	Resource string `json:"resource"`
	Claim    string `json:"claim"`
}

func creationBindClaims(c protocol.Command) ([]string, error) {
	switch c.Resource.Engine {
	case "stl":
		if c.QuickPairing != nil && c.QuickPairing.Selection.Carrier != nil {
			return engine.ReviewedCarrierClaims(c.QuickPairing.Selection, c.Node)
		}
		return (engine.STL{}).Claims(c.Resource), nil
	case "backhaul":
		return (engine.Backhaul{}).Claims(c.Resource), nil
	case "frp":
		return (engine.FRP{}).Claims(c.Resource), nil
	case "relay":
		if c.Resource.Relay != nil {
			return (&engine.RelayRuntime{}).Claims(c.Resource), nil
		}
	}
	return nil, nil
}

// These are the same native reservations the Agent enforces, not a
// socket inventory or a claim that the host is currently available.
func creationBindSelections(plan CreationPlanRecord) ([]CreationBindFinding, error) {
	if plan.Pair == nil {
		return nil, nil
	}
	for _, stage := range plan.Stages {
		for _, c := range stage.Commands {
			if c.Action != "ensure" {
				return nil, nil
			}
		}
	}
	var selections []CreationBindFinding
	for _, stage := range plan.Stages {
		for _, c := range stage.Commands {
			claims, err := creationBindClaims(c)
			if err != nil {
				return nil, diagnostic.Wrap("creation.preview.bind_selection", err)
			}
			for _, claim := range claims {
				if _, ok := engine.ParseBindInterval(claim); ok {
					selections = append(selections, CreationBindFinding{Node: c.Node, Stage: stage.ID, Resource: c.Resource.Key(), Claim: claim})
				}
			}
		}
	}
	return selections, nil
}

// Validate only mutually exclusive reservations selected in an ordinary
// create-only pair. Retained/historical plans remain decodable.
func validateCreationBindSelections(plan CreationPlanRecord) error {
	selections, err := creationBindSelections(plan)
	if err != nil {
		return err
	}
	for i, c := range selections {
		for _, p := range selections[:i] {
			if p.Node != c.Node || p.Resource == c.Resource || !engine.BindClaimsOverlap(p.Claim, c.Claim) {
				continue
			}
			detail := formatCreationBindConflict(c.Node, c.Claim, c.Stage, c.Resource, p.Claim, p.Stage, p.Resource)
			return diagnostic.WithDetail("creation.preview.bind_conflict", "validation", detail, errCreationBindSelection)
		}
	}
	return nil
}

// Current retained managed intent is useful early warning evidence, but
// not proof of a live socket. Use the same effective-record precedence
// as repair and dependency selection. No native IO, reservation, second
// queue or new admission prerequisite. Only selected nodes are read.
func observeCreationBindSelections(ctx context.Context, tx pgx.Tx, plan CreationPlanRecord) ([]CreationBindFinding, bool) {
	selected, err := creationBindSelections(plan)
	if err != nil {
		return nil, false
	}
	if len(selected) == 0 {
		return nil, true
	}
	nodes := map[string][]CreationBindFinding{}
	for _, v := range selected {
		nodes[v.Node] = append(nodes[v.Node], v)
	}
	matched := map[CreationBindFinding]bool{}
	for node, claims := range nodes {
		rows, err := tx.Query(ctx, "SELECT a.resource,"+currentResourceRecordFields+currentResourceRecordTables+
			" WHERE a.node=$1 AND (a.resource LIKE 'stl:%' OR a.resource LIKE 'backhaul:%' OR a.resource LIKE 'frp:%') ORDER BY a.resource", node)
		if err != nil {
			return nil, false
		}
		for rows.Next() {
			var key string
			var r currentResourceRecord
			if err := rows.Scan(&key, &r.spec, &r.present, &r.source, &r.operation, &r.localAuthority); err != nil {
				rows.Close()
				return nil, false
			}
			if r.localAuthority || r.present == nil || !*r.present {
				continue
			}
			resource, err := r.resource(key)
			if err != nil {
				rows.Close()
				return nil, false
			}
			existing, err := creationBindClaims(protocol.Command{Resource: resource})
			if err != nil {
				rows.Close()
				return nil, false
			}
			for _, c := range claims {
				if c.Resource == key || matched[c] {
					continue
				}
				for _, prior := range existing {
					if engine.BindClaimsOverlap(c.Claim, prior) {
						matched[c] = true
						break
					}
				}
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, false
		}
	}
	var findings []CreationBindFinding
	for _, c := range selected {
		if matched[c] {
			findings = append(findings, c)
			delete(matched, c)
		}
	}
	return findings, true
}

func formatCreationBindConflict(node, claim, stage, resource, priorClaim, priorStage, priorResource string) string {
	return fmt.Sprintf("node %s: %s (%s, %s) overlaps %s (%s, %s); select a different local bind address or port",
		node, claim, stage, resource, priorClaim, priorStage, priorResource)
}

// IsCreationBindConflictDiagnostic recognizes only the typed selection
// diagnostic. Do not let arbitrary transport or native error text cross
// the CLI's safe error boundary.
func IsCreationBindConflictDiagnostic(message string) bool {
	f := strings.Fields(message)
	if len(f) != 17 {
		return false
	}
	node := strings.TrimSuffix(f[1], ":")
	stage := strings.TrimSuffix(strings.TrimPrefix(f[3], "("), ",")
	resource := strings.TrimSuffix(f[4], ")")
	priorStage := strings.TrimSuffix(strings.TrimPrefix(f[7], "("), ",")
	priorResource := strings.TrimSuffix(f[8], ");")
	validResource := func(key string) bool {
		eng, instance, ok := strings.Cut(key, ":")
		return ok && (eng == "stl" || eng == "backhaul" || eng == "frp") && protocol.ValidID(instance)
	}
	return protocol.ValidID(node) && protocol.ValidID(stage) && protocol.ValidID(priorStage) &&
		validResource(resource) && validResource(priorResource) && resource != priorResource &&
		engine.BindClaimsOverlap(f[2], f[6]) &&
		message == formatCreationBindConflict(node, f[2], stage, resource, f[6], priorStage, priorResource)
}
