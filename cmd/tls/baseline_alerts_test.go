package main

import (
	"testing"

	"github.com/jmpsec/osctrl/pkg/alerts"
	"github.com/jmpsec/osctrl/pkg/baselines"
	"github.com/stretchr/testify/require"
)

func TestToBaselineDrifts(t *testing.T) {
	got := toBaselineDrifts([]baselines.Transition{{
		BaselineID: 1, BaselineName: "gpu", EnvironmentID: 2, Environment: "prod", NodeID: 3, NodeUUID: "A",
		Hostname: "gpu-node-29", Reason: "why",
		Differences: []baselines.Difference{
			{Column: "driver", Found: "550.54", Expected: []string{"560.35.*"}},
			{Column: "cuda", Found: "12.2", Expected: []string{"12.4", "12.5"}},
		},
	}})
	require.Equal(t, []alerts.BaselineDrift{{
		EnvironmentID: 2, Environment: "prod", NodeUUID: "A", Hostname: "gpu-node-29", Baseline: "gpu", Reason: "why",
		Differences: []alerts.DriftDifference{
			{Column: "driver", Found: "550.54", Expected: []string{"560.35.*"}},
			{Column: "cuda", Found: "12.2", Expected: []string{"12.4", "12.5"}},
		},
	}}, got)
}

func TestBaselineDriftHookNilMatcher(t *testing.T) {
	require.Nil(t, baselineDriftHook(nil))
}
