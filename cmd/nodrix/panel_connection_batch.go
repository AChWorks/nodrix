package main

import (
	"crypto/hmac"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Keep the page's cursor and grants intact. Only coalesce rows with a
// definite pair, preserving the first occurrence and individual row order.
func connectionPairGroups(rows []controller.ConnectionSummary) [][]controller.ConnectionSummary {
	var groups [][]controller.ConnectionSummary
	byPair := map[[2]string]int{}
	for _, row := range rows {
		if len(row.Nodes) == 2 {
			pair := [2]string(row.Nodes)
			if pair[1] < pair[0] {
				pair[0], pair[1] = pair[1], pair[0]
			}
			if i, ok := byPair[pair]; ok {
				groups[i] = append(groups[i], row)
				continue
			}
			byPair[pair] = len(groups)
		}
		groups = append(groups, []controller.ConnectionSummary{row})
	}
	return groups
}

// Staged values are ordinary untrusted form inputs, independent of the
// signed review. Keep them on POST only. Never carry a previous review,
// transient action, CSRF token or recursive list of siblings to a new path.
const stagedPath = "staged_path"

func pathFields(values url.Values) url.Values {
	v := url.Values{}
	for k, a := range values {
		switch k {
		case stagedPath, "path_action", "row_action", "edit_draft", "csrf", "prepared", "signature", "review_revision", "confirm":
			continue
		}
		v[k] = a
	}
	return v
}

func stagedValues(raw string) url.Values {
	var v url.Values
	if json.Unmarshal([]byte(raw), &v) != nil {
		return nil
	}
	return pathFields(v)
}

func (d *panelConnectionDraft) Staged() []url.Values {
	var out []url.Values
	for _, raw := range d.Values[stagedPath] {
		out = append(out, stagedValues(raw))
	}
	return out
}

func (d *panelConnectionDraft) changePath(action string) (*panelConnectionDraft, error) {
	drafts := slices.Clone(d.Values[stagedPath])
	current := pathFields(d.Values)
	invalid := func() (*panelConnectionDraft, error) { return d, connectionFormError("Invalid path selection.") }
	switch action {
	case "add":
		path, err := connectionFormDraft(current)
		if err != nil {
			return d, err
		}
		if !connectionHasEffects(path) {
			return d, missingPathEngine()
		}
		raw, err := json.Marshal(current)
		if err != nil {
			return d, err
		}
		drafts = append(drafts, string(raw))
		current = url.Values{"node_a": {path.Pair.NodeA}, "node_b": {path.Pair.NodeB}}
	case "discard":
		if len(drafts) == 0 {
			return invalid()
		}
		current = stagedValues(drafts[len(drafts)-1])
		if current == nil {
			return invalid()
		}
		drafts = drafts[:len(drafts)-1]
	default:
		op, s, _ := strings.Cut(action, ":")
		i, err := strconv.Atoi(s)
		if err != nil || i < 0 || i >= len(drafts) {
			return invalid()
		}
		switch op {
		case "remove":
			drafts = slices.Delete(drafts, i, i+1)
		case "edit":
			raw, err := json.Marshal(current)
			if err != nil {
				return d, err
			}
			current = stagedValues(drafts[i])
			if current == nil {
				return invalid()
			}
			drafts[i] = string(raw)
		default:
			return invalid()
		}
	}
	if len(drafts) > 0 {
		current[stagedPath] = drafts
	}
	return newPanelConnectionDraft(current), nil
}

// Row and path actions only modify the draft, including for no-script
// clients. A stale configuration must be redisplayed before review.
func postedConnectionDraft(form url.Values, canEdit bool) (d *panelConnectionDraft, editing, apply bool, err error) {
	row, path, back := form.Get("row_action"), form.Get("path_action"), form.Get("edit_draft") == "yes"
	for _, k := range []string{"row_action", "path_action", "edit_draft", "csrf"} {
		form.Del(k)
	}
	d = newPanelConnectionDraft(form)
	editing = back || row != "" || path != "" || d.SelectionChanged
	apply = !back && ((row == "" && path == "") || d.SelectionChanged)
	// Editing the staged list never compiles or confirms the active row.
	changeList := path != "" && path != "add"
	if changeList {
		apply = false
	}
	if canEdit && (!d.SelectionChanged || changeList) {
		switch {
		case row != "" && path != "":
			err = connectionFormError("Select one draft action.")
		case row != "":
			err = editConnectionRows(d.Values, row)
			d = newPanelConnectionDraft(d.Values)
		case path != "":
			d, err = d.changePath(path)
		}
	}
	return
}

func missingPathEngine() error {
	return diagnostic.Known("creation.batch.engine", "validation", errors.New("Select a link or transfer for each path."))
}

func (d *panelConnectionDraft) batchDraft() (controller.CreationBatchDraft, error) {
	var draft controller.CreationBatchDraft
	for _, v := range append(d.Staged(), d.Values) {
		path, err := connectionFormDraft(v)
		if err != nil {
			return draft, err
		}
		if !connectionHasEffects(path) {
			return draft, missingPathEngine()
		}
		draft.Paths = append(draft.Paths, path)
	}
	return draft, nil
}

func batchSignature(s panelSession, revision, raw string) string {
	if s.Human != nil {
		return humanConnectionSignature(s, revision, "batch\x00"+raw)
	}
	return operationSignature(s.ViewKey, "connection-batch\x00"+raw)
}

func (d *panelConnectionDraft) prepareBatch(review controller.CreationBatchReview, s panelSession, revision string) error {
	raw, err := json.Marshal(review)
	if err != nil {
		return err
	}
	d.Batch, d.Raw, d.ReviewRevision = &review, string(raw), revision
	d.Signature = batchSignature(s, revision, d.Raw)
	return nil
}

func (d *panelConnectionDraft) verifyBatch(s panelSession) bool {
	if s.ViewKey == "" || s.Human != nil && d.ReviewRevision == "" || !hmac.Equal([]byte(batchSignature(s, d.ReviewRevision, d.Raw)), []byte(d.Signature)) {
		return false
	}
	var review controller.CreationBatchReview
	if json.Unmarshal([]byte(d.Raw), &review) != nil || len(review.Paths) == 0 {
		return false
	}
	d.Batch = &review
	return true
}

func connectionBatchError(stage, class string) string {
	if class != "validation" {
		return ""
	}
	for _, kind := range []string{"identity", "resource", "operation", "engine"} {
		if strings.HasSuffix(stage, "creation.batch."+kind) {
			return "connection_batch_" + kind
		}
	}
	return ""
}

// Only an unsubmitted or definitively rejected workflow gets a retry form.
// Re-sign that exact path, excluding already confirmed and uncertain siblings.
type batchRetry struct{ Raw, Signature string }

func (d *panelConnectionDraft) setBatchResult(result *controller.CreationBatchResult, s panelSession) {
	d.BatchResult = result
	if result == nil {
		return
	}
	d.Retries = map[int]batchRetry{}
	for i, path := range result.Paths {
		if path.State != "failed" && path.State != "skipped" {
			continue
		}
		if i >= len(d.Batch.Paths) || d.Batch.Paths[i].Plan.WorkflowID != path.WorkflowID {
			continue
		}
		var retry panelConnectionDraft
		if err := retry.prepareBatch(controller.CreationBatchReview{Paths: d.Batch.Paths[i : i+1]}, s, d.ReviewRevision); err == nil {
			d.Retries[i] = batchRetry{retry.Raw, retry.Signature}
		}
	}
}
