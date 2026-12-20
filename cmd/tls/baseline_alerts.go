package main

import (
	"github.com/jmpsec/osctrl/pkg/alerts"
	"github.com/jmpsec/osctrl/pkg/baselines"
)

// baselineDriftHook sends the baseline sweep's drift transitions to the
// baseline_drift alert rules. nil when alerts are off.
func baselineDriftHook(m *alerts.IngestMatcher) func([]baselines.Transition) {
	if m == nil {
		return nil
	}
	return func(ts []baselines.Transition) { m.MatchBaselineDrift(toBaselineDrifts(ts)) }
}

func toBaselineDrifts(ts []baselines.Transition) []alerts.BaselineDrift {
	out := make([]alerts.BaselineDrift, len(ts))
	for i, t := range ts {
		diffs := make([]alerts.DriftDifference, len(t.Differences))
		for j, d := range t.Differences {
			diffs[j] = alerts.DriftDifference{Column: d.Column, Found: d.Found, Expected: d.Expected}
		}
		out[i] = alerts.BaselineDrift{EnvironmentID: t.EnvironmentID, Environment: t.Environment, NodeUUID: t.NodeUUID,
			Hostname: t.Hostname, Baseline: t.BaselineName, Reason: t.Reason, Differences: diffs}
	}
	return out
}
