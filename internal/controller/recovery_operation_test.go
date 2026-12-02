package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

func TestRestoreOperationAtomicPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record")
	j, err := createRestoreOperationJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	defer j.root.Close()
	o, err := ReadRestoreOperation(path)
	if err != nil || o.State != RestorePreparing || o.Intent != nil || o.Completion != nil {
		t.Fatal("preparation inferred a terminal state", err)
	}
	// An incomplete temporary file is not a published event.
	if err := j.root.WriteFile(".event-test.partial", []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	again, err := ReadRestoreOperation(path)
	if err != nil || !reflect.DeepEqual(o, again) {
		t.Fatal("unpublished event changed observed state", err)
	}
	a := RestoreOperationCompletion{ID: j.start.ID, At: time.Now().UTC(), State: RestoreNotStarted, FailureClass: "configuration"}
	b := a
	b.FailureClass = "canceled"
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, event := range []RestoreOperationCompletion{a, b} {
		wg.Add(1)
		go func() { defer wg.Done(); results <- j.publish(recoveryOperationResult, event) }()
	}
	wg.Wait()
	close(results)
	success, existing := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else if errors.Is(err, os.ErrExist) {
			existing++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || existing != 1 {
		t.Fatal("event publication was not exclusive")
	}
	observed, err := ReadRestoreOperation(path)
	if err != nil || observed.State != RestoreNotStarted || observed.Completion == nil ||
		(!reflect.DeepEqual(*observed.Completion, a) && !reflect.DeepEqual(*observed.Completion, b)) {
		t.Fatal("published event was not intact", err)
	}
	if _, err := createRestoreOperationJournal(path); !errors.Is(err, os.ErrExist) {
		t.Fatal("existing operation directory adopted", err)
	}
}

func TestRestoreOperationRejectsContradictoryRecords(t *testing.T) {
	for _, tc := range []struct {
		name       string
		completion func(id string) RestoreOperationCompletion
	}{
		{"foreign_id", func(string) RestoreOperationCompletion {
			return RestoreOperationCompletion{ID: diagnostic.NewRequestID(), At: time.Now().UTC(), State: RestoreNotStarted}
		}},
		{"unknown_without_intent", func(id string) RestoreOperationCompletion {
			return RestoreOperationCompletion{ID: id, At: time.Now().UTC(), State: RestoreOutcomeUnknown}
		}},
		{"verified_without_intent", func(id string) RestoreOperationCompletion {
			zero := 0
			return RestoreOperationCompletion{ID: id, At: time.Now().UTC(), State: RestoreIdentityVerified, NativeExitCode: &zero}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "record")
			j, err := createRestoreOperationJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			defer j.root.Close()
			if err := j.publish(recoveryOperationResult, tc.completion(j.start.ID)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := ReconcileRestoreOperation(context.Background(), path, nil); err == nil {
				t.Fatal("contradictory terminal event accepted")
			}
		})
	}
}
