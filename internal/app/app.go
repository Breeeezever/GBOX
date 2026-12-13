// Package app coordinates configuration, activation and rollback.
package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"
	"vpskit/internal/client"
	"vpskit/internal/core"
	"vpskit/internal/model"
	"vpskit/internal/store"
)

type Services interface {
	Status(context.Context) (map[string]bool, error)
	Stop(context.Context) error
	Start(context.Context, *model.State) error
	Healthy(context.Context, *model.State) error
	Hop(context.Context, *model.State) error
	ClearHop(context.Context) error
	Enable(context.Context, *model.State) error
}
type Engine struct {
	Paths          model.Paths
	Services       Services
	ExtraRoots     []string
	Check          func(context.Context, string, string) error
	Reload         func(context.Context) error
	RestoreEnabled func(context.Context, map[string]bool) error
	Enabled        func(context.Context) (map[string]bool, error)
	RestoreActive  func(context.Context, *model.State, map[string]bool) error
}
type Options struct {
	Prepare func(context.Context) error
	// Certificate maintenance must not apply or discard an independently edited
	// state.json. This mode accepts only the existing committed configuration.
	PreserveEditable bool
}

func (e *Engine) roots() []string {
	return append([]string{e.Paths.Etc, e.Paths.Lib, e.Paths.Exports(), filepath.Join(e.Paths.Data, "site"), e.Paths.Self}, e.ExtraRoots...)
}
func (e *Engine) JournalDir() string { return filepath.Join(e.Paths.Data, "transaction") }

// A full activation checks every configured service. Recovery checks only the
// services that were active before the transaction, including partial outages.
type activeHealth interface {
	HealthyActive(context.Context, *model.State, map[string]bool) error
}

func (e *Engine) checkRestored(ctx context.Context, old *model.State, active map[string]bool) error {
	if len(active) == 0 {
		return nil
	}
	if checker, ok := e.Services.(activeHealth); ok {
		return checker.HealthyActive(ctx, old, active)
	}
	if active["vpskit-core"] || active["vpskit-web"] {
		return e.Services.Healthy(ctx, old)
	}
	return nil
}
func (e *Engine) rollback(ctx context.Context, t *store.Transaction, touched bool) (err error) {
	var errs []error
	if er := t.ValidateSnapshot(); er != nil {
		return er
	}
	if touched {
		t.Journal.Phase = store.RollingBack
		defer func() {
			if err != nil && t.Journal.Phase == store.RollingBack {
				t.Journal.Phase = store.RecoveryFailed
				err = errors.Join(err, t.ClearActivating())
			}
		}()
	}
	if er := t.ClearActivating(); er != nil {
		return er
	}
	if touched {
		if er := e.Services.Stop(ctx); er != nil {
			errs = append(errs, er)
		}
	}
	if er := t.Restore(); er != nil {
		errs = append(errs, er)
		return errors.Join(errs...)
	}
	if touched {
		if er := t.MarkActivating(); er != nil {
			return er
		}
	}
	if e.Reload != nil {
		if er := e.Reload(ctx); er != nil {
			errs = append(errs, er)
		}
	}
	if e.RestoreEnabled != nil {
		if er := e.RestoreEnabled(ctx, t.Journal.Enabled); er != nil {
			errs = append(errs, er)
		}
	}
	if touched {
		old, er := model.Load(e.Paths.Applied())
		if errors.Is(er, os.ErrNotExist) {
			old = nil
			er = nil
		}
		if er != nil {
			errs = append(errs, er)
		}
		if old != nil {
			active := t.Journal.Active
			live := active["vpskit-core"] || active["vpskit-web"]
			if live {
				er = e.Services.Hop(ctx, old)
			} else {
				er = e.Services.ClearHop(ctx)
			}
			if er == nil {
				if e.RestoreActive != nil {
					er = e.RestoreActive(ctx, old, active)
				} else if live {
					er = e.Services.Start(ctx, old)
				}
			}
			if er != nil {
				errs = append(errs, er)
			} else if er = e.checkRestored(ctx, old, active); er != nil {
				errs = append(errs, fmt.Errorf("restored services unhealthy: %w", er))
			}
		} else {
			if er = e.Services.ClearHop(ctx); er != nil {
				errs = append(errs, er)
			}
		}
	}
	if len(errs) == 0 {
		// A cleanup failure must not recreate a partially removed journal.
		t.Journal.Phase = ""
		return t.Clean()
	}
	return errors.Join(errs...)
}
func (e *Engine) Recover(ctx context.Context) error {
	if _, er := os.Stat(e.JournalDir()); errors.Is(er, os.ErrNotExist) {
		return nil
	}
	t, er := store.Open(e.JournalDir(), e.roots())
	if er != nil {
		return fmt.Errorf("cannot read pending transaction: %w", er)
	}
	if t.Journal.Committed {
		return t.Clean()
	}
	return e.rollback(ctx, t, t.Journal.Phase != store.Prepared || t.Journal.Activating)
}

// RecoverBoot runs before service jobs. It restores durable files and boot
// registrations only: synchronous start/stop here would wait on the calling
// recovery unit's own ordering dependency. Core's static init dependencies must
// already include web and hop even if the candidate disabled them. Their guards
// inspect the restored snapshots only after this gate exits. Re-enabling a unit
// alone cannot add it to the init system's already computed boot transaction.
func (e *Engine) RecoverBoot(ctx context.Context) error {
	if _, er := os.Stat(e.JournalDir()); errors.Is(er, os.ErrNotExist) {
		return nil
	}
	t, er := store.Open(e.JournalDir(), e.roots())
	if er != nil {
		return er
	}
	if t.Journal.Committed {
		return t.Clean()
	}
	if er = t.ClearActivating(); er != nil {
		return er
	}
	if er = t.Restore(); er != nil {
		return er
	}
	if e.Reload != nil {
		if er = e.Reload(ctx); er != nil {
			return er
		}
	}
	if e.RestoreEnabled != nil {
		if er = e.RestoreEnabled(ctx, t.Journal.Enabled); er != nil {
			return er
		}
	}
	return t.Clean()
}

// ActivationOwnedBy permits the recovery gate to pass only for the lock owner
// that has already validated candidates and is intentionally starting services.
func (e *Engine) ActivationOwnedBy(pid int) bool {
	if pid <= 0 {
		return false
	}
	t, er := store.Open(e.JournalDir(), e.roots())
	return er == nil && !t.Journal.Committed && t.Journal.Activating && t.Journal.OwnerPID == pid
}
func (e *Engine) Apply(ctx context.Context, s *model.State, o Options) (err error) {
	if err = model.Validate(s); err != nil {
		return err
	}
	if err = e.Recover(ctx); err != nil {
		return err
	}
	var oldApplied []byte
	oldApplied, err = os.ReadFile(e.Paths.Applied())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if errors.Is(err, os.ErrNotExist) {
		if _, er := os.Stat(e.Paths.State()); er == nil {
			return fmt.Errorf("existing editable state has no committed snapshot: export/import it on a fresh VPS; refusing unsafe overwrite")
		}
	}
	if o.PreserveEditable {
		applied, er := model.Load(e.Paths.Applied())
		if er != nil {
			return fmt.Errorf("maintenance requires an existing committed state: %w", er)
		}
		if er = model.Validate(applied); er != nil {
			return er
		}
		if !reflect.DeepEqual(s, applied) {
			return errors.New("maintenance cannot change the committed configuration")
		}
	}
	active, er := e.Services.Status(ctx)
	if er != nil {
		return er
	}
	enabled := map[string]bool{}
	if e.Enabled != nil {
		enabled, er = e.Enabled(ctx)
		if er != nil {
			return er
		}
	}
	overrides := map[string]store.SavedFile{}
	if len(oldApplied) > 0 && !o.PreserveEditable {
		overrides[e.Paths.State()] = store.SavedFile{Data: oldApplied, Mode: 0600}
	}
	t, er := store.BeginWithOverrides(e.JournalDir(), e.roots(), active, enabled, overrides)
	if er != nil {
		return er
	}
	touched := false
	defer func() {
		if err != nil && !t.Journal.Committed {
			recovery, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			if er := e.rollback(recovery, t, touched); er != nil {
				err = errors.Join(err, fmt.Errorf("rollback incomplete; recovery journal retained: %w", er))
			}
		}
	}()
	if o.Prepare != nil {
		if err = o.Prepare(ctx); err != nil {
			return err
		}
	}
	config, er := core.Render(s, e.Paths)
	if er != nil {
		return er
	}
	exports, er := client.Render(s)
	if er != nil {
		return er
	}
	candidate := filepath.Join(e.Paths.Etc, "candidate-server.json")
	if err = store.Atomic(candidate, config, 0600); err != nil {
		return err
	}
	defer os.Remove(candidate)
	check := e.Check
	if check == nil {
		check = core.Check
	}
	if err = check(ctx, e.Paths.Core(), candidate); err != nil {
		return err
	}
	clientCandidate := filepath.Join(e.Paths.Etc, "candidate-client.json")
	if err = store.Atomic(clientCandidate, exports["sing-box.json"], 0600); err != nil {
		return err
	}
	defer os.Remove(clientCandidate)
	if err = check(ctx, e.Paths.Core(), clientCandidate); err != nil {
		return err
	}
	// Persist this before Stop. A crash in Stop must resume as a full recovery.
	if err = t.SetPhase(store.Switching); err != nil {
		return err
	}
	touched = true
	if err = e.Services.Stop(ctx); err != nil {
		return err
	}
	if err = store.Atomic(e.Paths.Config(), config, 0600); err != nil {
		return err
	}
	encoded, er := model.Encode(s)
	if er != nil {
		return er
	}
	if !o.PreserveEditable {
		if err = store.Atomic(e.Paths.State(), encoded, 0600); err != nil {
			return err
		}
	}
	if err = store.Atomic(filepath.Join(e.Paths.Etc, "running-state.json"), encoded, 0600); err != nil {
		return err
	}
	for name, data := range exports {
		if filepath.Base(name) != name {
			return fmt.Errorf("unsafe export name")
		}
		if err = store.Atomic(filepath.Join(e.Paths.Exports(), name), data, 0600); err != nil {
			return err
		}
	}
	if err = e.Services.Hop(ctx, s); err != nil {
		return err
	}
	if err = t.MarkActivating(); err != nil {
		return err
	}
	if prepared, ok := e.Services.(interface {
		StartPrepared(context.Context, *model.State) error
	}); ok {
		err = prepared.StartPrepared(ctx, s)
	} else {
		err = e.Services.Start(ctx, s)
	}
	if err != nil {
		return err
	}
	if err = t.SetPhase(store.Verifying); err != nil {
		return err
	}
	if err = e.Services.Healthy(ctx, s); err != nil {
		return err
	}
	if err = e.Services.Enable(ctx, s); err != nil {
		return err
	}
	if err = store.Atomic(e.Paths.Applied(), encoded, 0600); err != nil {
		return err
	}
	if err = t.Finish(); err != nil {
		if t.Journal.Committed {
			return fmt.Errorf("configuration committed; transaction cleanup pending: %w", err)
		}
		return err
	}
	return nil
}
