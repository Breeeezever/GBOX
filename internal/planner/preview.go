package planner

import "vpskit/internal/model"

// Impact can be serialized safely. It deliberately carries no config values.
type Impact struct {
	Scope    Change `json:"scope"`
	Restart  bool   `json:"restart_services"`
	Exports  bool   `json:"refresh_exports"`
	CheckTLS bool   `json:"check_certificate"`
}

func Preview(before, after *model.State, assets bool) Impact {
	scope := Plan(before, after)
	if assets {
		scope = Activate
	}
	return Impact{Scope: scope, Restart: scope == Activate, Exports: scope == Activate || scope == Exports, CheckTLS: scope == Activate && after != nil && model.NeedsCert(after)}
}
