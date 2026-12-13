package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"vpskit/internal/client"
	"vpskit/internal/core"
	"vpskit/internal/model"
	"vpskit/internal/planner"
	"vpskit/internal/store"
)

func (e *Engine) statePaths() []string {
	return []string{e.Paths.State(), filepath.Join(e.Paths.Etc, "running-state.json"), e.Paths.Applied()}
}
func (e *Engine) recoveryRoots() []string { return append(e.roots(), e.statePaths()...) }

// ApplyLight is only for explicit changes to an existing deployment, with the
// management lock held. Never use it for installation, repair or asset updates.
// All live files must still match the base used to compute the change.
func (e *Engine) ApplyLight(ctx context.Context, base, candidate *model.State) (err error) {
	base, candidate = model.Clone(base), model.Clone(candidate)
	if err = model.Validate(base); err != nil {
		return err
	}
	if err = model.Validate(candidate); err != nil {
		return err
	}
	plan := planner.Plan(base, candidate)
	switch plan {
	case planner.Unchanged:
		return nil
	case planner.Subscription, planner.Exports:
	default:
		return errors.New("change requires full activation")
	}
	states := e.statePaths()
	for _, path := range states {
		current, er := model.Load(path)
		if er != nil {
			return er
		}
		if er = model.Validate(current); er != nil {
			return er
		}
		if !reflect.DeepEqual(current, base) {
			return fmt.Errorf("state changed before lightweight update: %s", filepath.Base(path))
		}
	}
	encoded, err := model.Encode(candidate)
	if err != nil {
		return err
	}
	var exports map[string][]byte
	roots := append([]string(nil), states...)
	if plan == planner.Exports {
		exports, err = client.Render(candidate)
		if err != nil {
			return err
		}
		roots = append(roots, e.Paths.Exports())
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	tx, err := store.Begin(e.JournalDir(), roots, nil, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err == nil || tx.Journal.Committed {
			return
		}
		if er := restoreLight(tx); er != nil {
			err = errors.Join(err, fmt.Errorf("lightweight rollback failed, run vpskit recover: %w", er))
		}
	}()
	if err = tx.SetPhase(store.Metadata); err != nil {
		return err
	}
	if plan == planner.Exports {
		// Validate the actual candidate with the installed core. Never replace
		// an export if validation fails. The temporary file lives in the journal.
		temp := filepath.Join(tx.Dir, "client.json")
		if err = store.Atomic(temp, exports["sing-box.json"], 0600); err != nil {
			return err
		}
		check := e.Check
		if check == nil {
			check = core.Check
		}
		if err = check(ctx, e.Paths.Core(), temp); err != nil {
			return err
		}
		if err = e.writeExports(exports); err != nil {
			return err
		}
	}
	// Applied is the sole web publication point. Replace it last.
	for _, path := range states {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = store.Atomic(path, encoded, 0600); err != nil {
			return err
		}
	}
	if err = tx.Finish(); err != nil && tx.Journal.Committed {
		return fmt.Errorf("configuration committed; transaction cleanup pending: %w", err)
	}
	return err
}
func restoreLight(t *store.Transaction) error {
	if err := t.Restore(); err != nil {
		return err
	}
	return t.Clean()
}
func (e *Engine) writeExports(exports map[string][]byte) error {
	for name, data := range exports {
		if filepath.Base(name) != name {
			return fmt.Errorf("unsafe export name")
		}
		if err := store.Atomic(filepath.Join(e.Paths.Exports(), name), data, 0600); err != nil {
			return err
		}
	}
	// This optional managed file must disappear after switching away from a
	// private CA. Other files in the directory are not owned by this operation.
	if _, ok := exports["client-notes.txt"]; !ok {
		if err := os.Remove(filepath.Join(e.Paths.Exports(), "client-notes.txt")); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
