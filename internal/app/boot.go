package app

import (
	"fmt"
	"path/filepath"

	"vpskit/internal/model"
)

// ServiceNeeded is the read-only, lock-free query used by init service guards.
// It reads the exact same running snapshot as serve: boot recovery restores that
// snapshot before the query, while Apply writes it before activating services.
// The caller prints true/false only on success; errors must fail the unit closed.
func ServiceNeeded(p model.Paths, name string) (bool, error) {
	if name != "web" {
		return false, fmt.Errorf("unknown conditional service %q", name)
	}
	state, err := model.Load(filepath.Join(p.Etc, "running-state.json"))
	if err != nil {
		return false, err
	}
	if err = model.Validate(state); err != nil {
		return false, err
	}
	return model.NeedsWeb(state), nil
}
