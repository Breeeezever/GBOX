// Package planner classifies validated state changes. New fields default to a
// full activation until they are explicitly proven to be client-only.
package planner

import (
	"reflect"
	"vpskit/internal/model"
)

type Change string

const (
	Unchanged    Change = "unchanged"
	Subscription Change = "subscription"
	Exports      Change = "exports"
	Activate     Change = "activate"
)

func Plan(before, after *model.State) Change {
	if before == nil || after == nil {
		return Activate
	}
	if reflect.DeepEqual(before, after) {
		return Unchanged
	}
	base := model.Clone(before)
	if base.Subscription != nil && after.Subscription != nil {
		base.Subscription.IntervalHours = after.Subscription.IntervalHours
		base.Subscription.Token = after.Subscription.Token
		if reflect.DeepEqual(base, after) {
			return Subscription
		}
	}
	base.Fingerprint = after.Fingerprint
	for k, node := range base.Nodes {
		if node == nil || after.Nodes[k] == nil {
			return Activate
		}
		node.Name = after.Nodes[k].Name
		node.Fingerprint = after.Nodes[k].Fingerprint
	}
	if reflect.DeepEqual(base, after) {
		return Exports
	}
	return Activate
}
