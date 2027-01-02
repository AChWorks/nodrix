package controller

import "slices"

// DeliveryCategory groups current application evidence for the Overview.
// A successful latest check can still be degraded by a confirmed failure
// in that same check's retained window. No reply is not proof of a fault.
func (tile OverviewConnectionTile) DeliveryCategory() string {
	if tile.Delivery == "issue" || tile.Issue() != nil {
		return "failed"
	}
	switch tile.Delivery {
	case "observed":
		category := "healthy"
		for _, sample := range tile.Samples {
			if slices.Contains(sample.Outcomes, "response_issue_observed") {
				return "degraded"
			}
			if slices.ContainsFunc(sample.Outcomes, func(s string) bool { return s != "response_observed" }) {
				category = "unknown"
			}
		}
		return category
	case "stale":
		return "stale"
	case "mixed":
		for _, sample := range tile.Samples {
			if checkSignal(sample.Check) == "stale" {
				return "stale"
			}
		}
	}
	return "unknown"
}
