package controller

import (
	"errors"
	"fmt"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

var errCreationBindSelection = errors.New("overlapping selected local bind claims")

// Validate only the mutually exclusive local reservations explicitly
// selected in an ordinary create-only pair. These are the same claims
// the Agent enforces, not a socket inventory or a claim that a host is
// currently available. Retained/historical plans remain decodable.
func validateCreationBindSelections(plan CreationPlanRecord) error {
	if plan.Pair == nil {
		return nil
	}
	for _, stage := range plan.Stages {
		for _, c := range stage.Commands {
			if c.Action != "ensure" {
				return nil
			}
		}
	}
	type reservation struct {
		node, resource, claim, stage string
	}
	var prior []reservation
	for _, stage := range plan.Stages {
		for _, c := range stage.Commands {
			var claims []string
			switch c.Resource.Engine {
			case "stl":
				if c.QuickPairing != nil && c.QuickPairing.Selection.Carrier != nil {
					var err error
					claims, err = engine.ReviewedCarrierClaims(c.QuickPairing.Selection, c.Node)
					if err != nil {
						return diagnostic.Wrap("creation.preview.bind_selection", err)
					}
				} else {
					claims = (engine.STL{}).Claims(c.Resource)
				}
			case "backhaul":
				claims = (engine.Backhaul{}).Claims(c.Resource)
			case "frp":
				claims = (engine.FRP{}).Claims(c.Resource)
			}
			for _, claim := range claims {
				if _, ok := engine.ParseBindInterval(claim); !ok {
					continue
				}
				for _, p := range prior {
					if p.node != c.Node || p.resource == c.Resource.Key() || !engine.BindClaimsOverlap(p.claim, claim) {
						continue
					}
					// All interpolated identifiers are validated protocol IDs
					// and canonical typed bind claims from the user's selection.
					detail := formatCreationBindConflict(
						c.Node, claim, stage.ID, c.Resource.Key(), p.claim, p.stage, p.resource)
					return diagnostic.WithDetail("creation.preview.bind_conflict", "validation", detail, errCreationBindSelection)
				}
				prior = append(prior, reservation{c.Node, c.Resource.Key(), claim, stage.ID})
			}
		}
	}
	return nil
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
