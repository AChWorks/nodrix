package controller

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// ParsePathDependency selects the immutable declared dependency of an
// endpoint. It does not resolve a new native revision or prove traversal.
func ParsePathDependency(raw string) (protocol.ProbeDependency, error) {
	var d protocol.ProbeDependency
	// Fence zero is a valid explicit revision; a missing/null fence is
	// not an exact selection.
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &fields) != nil || len(fields) != 5 || len(fields["fence"]) == 0 || string(fields["fence"]) == "null" {
		return d, ErrBrowseQuery
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil || d.Validate() != nil || dec.Decode(new(any)) != io.EOF {
		return protocol.ProbeDependency{}, ErrBrowseQuery
	}
	return d, nil
}

// PathRunDependencyDirections identifies the exact declarations, not the
// observed route. Both endpoint roles and all retained directions count.
func PathRunDependencyDirections(run protocol.PathRun, d protocol.ProbeDependency) []string {
	var matches []string
	for _, direction := range run.Directions {
		if slices.Contains(direction.Sender.Dependencies, d) || slices.Contains(direction.Receiver.Dependencies, d) {
			matches = append(matches, direction.Direction)
		}
	}
	return matches
}

type PathRunSummary struct {
	ID, PlanID                          string
	Revision                            uint64
	CreatedAt                           time.Time
	Sender, Receiver                    string
	Matches                             []PathRunDirectionSummary
	Children, Finished, CancelRequested int64
}

type PathRunDirectionSummary struct {
	Direction, Sender, Receiver, Workload string
}

// Page one immutable anchor per run (the earliest receiver job), then
// count only that run's indexed child records. Job terminal counts are
// progress, not a receiver-qualified throughput result.
func (s *Store) ListPathRuns(ctx context.Context, q BrowseQuery) (BrowsePage[PathRunSummary], error) {
	out := BrowsePage[PathRunSummary]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Items: []PathRunSummary{}}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	return s.listPathRunsFrom(ctx, tx, at, q)
}

// PathRunResults enriches the owner’s bounded history page in one batch
// inside the same snapshot. Reuse the detail reader so terminal job counts
// cannot be mistaken for a correlated receiver measurement.
func (s *Store) PathRunResults(ctx context.Context, q BrowseQuery) (BrowsePage[PathRunSummary], map[string][]PathDirectionResult, error) {
	var page BrowsePage[PathRunSummary]
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return page, nil, err
	}
	defer tx.Rollback(ctx)
	page, err = s.listPathRunsFrom(ctx, tx, at, q)
	if err != nil || len(page.Items) == 0 {
		return page, nil, err
	}
	var batch pgx.Batch
	for _, row := range page.Items {
		batch.Queue(pathRunSQL, row.ID)
	}
	results := tx.SendBatch(ctx, &batch)
	defer results.Close()
	directions := make(map[string][]PathDirectionResult, len(page.Items))
	for _, row := range page.Items {
		rows, err := results.Query()
		if err != nil {
			return page, nil, err
		}
		view, err := s.scanPathRun(rows, row.ID)
		if err != nil {
			return page, nil, err
		}
		directions[row.ID] = view.Directions
	}
	return page, directions, results.Close()
}

func (s *Store) listPathRunsFrom(ctx context.Context, tx pgx.Tx, at time.Time, q BrowseQuery) (BrowsePage[PathRunSummary], error) {
	out := BrowsePage[PathRunSummary]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Items: []PathRunSummary{}}
	p, limit, err := s.browsePosition("path_runs", q)
	if err != nil {
		return out, err
	}
	out.AsOf = at
	var sender, receiver any
	if p.Dependency != "" {
		d, err := ParsePathDependency(p.Dependency)
		if err != nil {
			return out, err
		}
		// JSON containment includes node, epoch, resource, fence and spec.
		// Filter all receiver anchors (one per direction) before pagination;
		// the earliest run anchor need not itself declare this dependency.
		s, _ := json.Marshal(map[string]any{"sender": map[string]any{"dependencies": []protocol.ProbeDependency{d}}})
		r, _ := json.Marshal(map[string]any{"receiver": map[string]any{"dependencies": []protocol.ProbeDependency{d}}})
		sender, receiver = string(s), string(r)
	}
	rows, err := tx.Query(ctx, `SELECT j.seq,j.command,j.created_at,
 (SELECT count(*) FROM jobs k WHERE k.command->>'action' IN ('path_measure','path_service_measure') AND k.command->'path_workload'->>'run_id'=j.command->'path_workload'->>'run_id'),
 (SELECT count(*) FROM jobs k WHERE k.command->>'action' IN ('path_measure','path_service_measure') AND k.command->'path_workload'->>'run_id'=j.command->'path_workload'->>'run_id' AND k.state IN ('verified','rejected','uncertain')),
 (SELECT count(*) FROM jobs k WHERE k.command->>'action' IN ('path_measure','path_service_measure') AND k.command->'path_workload'->>'run_id'=j.command->'path_workload'->>'run_id' AND k.cancel_requested),
 matched.commands
 FROM jobs j
 JOIN LATERAL (SELECT jsonb_agg(k.command ORDER BY k.seq) AS commands FROM jobs k
 WHERE k.command->>'action' IN ('path_measure','path_service_measure') AND k.command->'path_workload'->>'role'='receiver'
 AND k.command->'path_workload'->>'run_id'=j.command->'path_workload'->>'run_id'
 AND ($2='' OR k.command->'path_workload'->'direction'->'sender'->>'node'=$2 OR k.command->'path_workload'->'direction'->'receiver'->>'node'=$2)
 AND ($5::jsonb IS NULL OR (k.command->'path_workload'->'direction') @> $5::jsonb OR (k.command->'path_workload'->'direction') @> $6::jsonb)
 AND ($7='' OR k.command->'path_workload'->'direction'->'sender'->>'node'=$7)
 AND ($8='' OR k.command->'path_workload'->'direction'->'receiver'->>'node'=$8)
 AND ($9='' OR k.command->'path_workload'->'direction'->>'direction'=$9)
 AND ($10='' OR k.command->'path_workload'->'direction'->>'protocol'=$10)) matched ON matched.commands IS NOT NULL
 WHERE j.command->>'action' IN ('path_measure','path_service_measure') AND j.command->'path_workload'->>'role'='receiver'
 AND NOT EXISTS (SELECT 1 FROM jobs k WHERE k.command->>'action' IN ('path_measure','path_service_measure') AND k.command->'path_workload'->>'run_id'=j.command->'path_workload'->>'run_id' AND k.command->'path_workload'->>'role'='receiver' AND k.seq<j.seq)
 AND ($1=0 OR j.seq<$1)
 AND ($3='' OR strpos(lower(j.command->'path_workload'->>'run_id'),lower($3))>0 OR strpos(lower(j.command->'path_workload'->>'plan_id'),lower($3))>0)
 AND ($11::timestamptz IS NULL OR j.created_at >= $11)
 AND ($12::timestamptz IS NULL OR j.created_at < $12)
 ORDER BY j.seq DESC LIMIT $4`, p.LastSequence, q.Node, q.Search, limit+1, sender, receiver, q.Source, q.Destination, q.Direction, q.Workload, pathBrowseTime(q.Since), pathBrowseTime(q.Until))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	var last int64
	for rows.Next() {
		var seq int64
		var c protocol.Command
		var matchedJSON []byte
		var row PathRunSummary
		if err = rows.Scan(&seq, &c, &row.CreatedAt, &row.Children, &row.Finished, &row.CancelRequested, &matchedJSON); err != nil {
			return out, err
		}
		if int64(len(out.Items)) == limit {
			p.LastSequence = last
			out.NextCursor, err = cursorEncode(p)
			if err != nil {
				return out, err
			}
			break
		}
		if c.Validate() != nil || c.Path == nil {
			return out, errors.New("invalid retained path anchor")
		}
		t := c.Path
		row.ID, row.PlanID, row.Revision, row.Sender, row.Receiver = t.RunID, t.PlanID, t.Revision, t.Direction.Sender.Node, t.Direction.Receiver.Node
		var matches []protocol.Command
		if err = json.Unmarshal(matchedJSON, &matches); err != nil || len(matches) == 0 {
			return out, errors.New("invalid retained path matches")
		}
		for _, match := range matches {
			if match.Validate() != nil || match.Path == nil || match.Path.RunID != row.ID {
				return out, errors.New("invalid retained path match")
			}
			d := match.Path.Direction
			row.Matches = append(row.Matches, PathRunDirectionSummary{Direction: d.Direction, Sender: d.Sender.Node, Receiver: d.Receiver.Node, Workload: d.Protocol})
		}
		out.Items = append(out.Items, row)
		last = seq
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return out, err
	}
	return out, nil
}

func pathBrowseTime(value string) any {
	if value == "" {
		return nil
	}
	t, _ := time.Parse(time.RFC3339, value) // already validated by browsePosition
	return t
}

type PreparedPathRun struct {
	Intent           protocol.PathRun `json:"intent"`
	Epoch            string           `json:"epoch"`
	WriterGeneration string           `json:"writer_generation,omitempty"`
	Actor            string           `json:"actor"`
}

func (s *Store) PreviewPathRun(ctx context.Context, r protocol.PathRun, actor string) (PreparedPathRun, error) {
	out := PreparedPathRun{Intent: r, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Actor: actor}
	if err := r.Validate(); err != nil {
		return out, diagnostic.Known("path.preview", "validation", err)
	}
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	seen := map[string]bool{}
	for _, c := range s.pathCommands(r, actor) {
		if err := c.Validate(); err != nil {
			return out, diagnostic.Known("path.preview.command", "validation", err)
		}
		if seen[c.Node] {
			continue
		}
		seen[c.Node] = true
		var active bool
		err = tx.QueryRow(ctx, `SELECT enrolled AND NOT revoked AND writer_generation=$2 AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$2) FROM nodes WHERE id=$1`, c.Node, s.writerGeneration).Scan(&active)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !active {
			return out, diagnostic.Known("path.preview.node", "conflict", ErrConflict)
		}
		if err != nil {
			return out, err
		}
	}
	return out, nil
}
func (s *Store) SubmitPreparedPathRun(ctx context.Context, p PreparedPathRun, actor string) error {
	if p.Actor != actor || p.Epoch != s.epoch || p.WriterGeneration != s.writerGeneration {
		return diagnostic.Known("path.preview.changed", "conflict", ErrConflict)
	}
	return s.EnqueuePathRun(ctx, p.Intent, actor)
}

// Resolve a selected current retained resource into the existing exact
// dependency contract. This is a preview, not native observation. When
// the two current records conflict, do not silently pick a revision.
func (s *Store) ResolvePathDependency(ctx context.Context, node, key string) (protocol.ProbeDependency, error) {
	return s.resolvePathDependency(ctx, s.db, node, key)
}

func (s *Store) resolvePathDependency(ctx context.Context, reader rowReader, node, key string) (protocol.ProbeDependency, error) {
	var out protocol.ProbeDependency
	if !protocol.ValidID(node) || protocol.TelemetryKind(key) == "" {
		return out, diagnostic.Known("path.dependency.select", "validation", errors.New("valid selected native dependency required"))
	}
	var fence int64
	var central, returned []byte
	var cf, rf *int64
	var cp, rp *bool
	err := reader.QueryRow(ctx, `SELECT a.fence,d.spec,d.verified_fence,d.present,r.spec,r.fence,r.present FROM resource_authority a
 LEFT JOIN desired d ON d.node=a.node AND d.resource=a.resource
 LEFT JOIN returned_state r ON r.node=a.node AND r.resource=a.resource
 WHERE a.node=$1 AND a.resource=$2`, node, key).Scan(&fence, &central, &cf, &cp, &returned, &rf, &rp)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, diagnostic.Known("path.dependency.missing", "conflict", ErrConflict)
	}
	if err != nil {
		return out, err
	}
	digest := func(raw []byte, f *int64, p *bool) string {
		if f == nil || *f != fence || p == nil || !*p {
			return ""
		}
		var v protocol.Resource
		if json.Unmarshal(raw, &v) != nil || v.Validate() != nil || v.Key() != key {
			return ""
		}
		b, _ := json.Marshal(v)
		return protocol.Digest(b)
	}
	if cf != nil && *cf == fence && cp != nil && !*cp {
		return out, diagnostic.Known("path.dependency.not_current", "conflict", ErrConflict)
	}
	a, b := digest(central, cf, cp), digest(returned, rf, rp)
	if a != "" && b != "" && a != b {
		return out, diagnostic.Known("path.dependency.ambiguous", "conflict", ErrConflict)
	}
	if a == "" {
		a = b
	}
	if a == "" {
		return out, diagnostic.Known("path.dependency.not_current", "conflict", ErrConflict)
	}
	out = protocol.ProbeDependency{Node: node, Epoch: s.epoch, Resource: key, Fence: fence, SpecSHA256: a}
	if err = out.Validate(); err != nil {
		return out, diagnostic.Known("path.dependency.validate", "validation", err)
	}
	return out, nil
}
