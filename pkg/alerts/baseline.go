package alerts

import (
	"fmt"
	"strings"
)

// baseline.go — drift alerts (SourceBaselineDrift). The baseline sweep in
// osctrl-tls reports each node entering drifted once; these become hits.

const (
	// maxBaselineNameLen is the baseline name column size.
	maxBaselineNameLen = 128
	// maxExpectedInDetail bounds the expected values shown per difference.
	maxExpectedInDetail = 3
)

// DriftDifference is one column whose value is not allowed.
type DriftDifference struct {
	Column   string
	Found    string
	Expected []string
}

// BaselineDrift is one node entering drifted for one baseline.
type BaselineDrift struct {
	EnvironmentID uint
	Environment   string
	NodeUUID      string
	Hostname      string
	Baseline      string
	// Reason is set when there are no differences, such as "no rows".
	Reason      string
	Differences []DriftDifference
}

// MatchBaselineDrift turns drift events into hits for the rules they match.
func (rs *RuleSet) MatchBaselineDrift(drifts []BaselineDrift) []Hit {
	var hits []Hit
	for i := range rs.baselineDrift {
		r := &rs.baselineDrift[i]
		for _, d := range drifts {
			if !r.ruleApplies(d.EnvironmentID) || (r.nodeScope != "" && r.nodeScope != d.NodeUUID) {
				continue
			}
			if r.baselineName != "" && r.baselineName != d.Baseline {
				continue
			}
			hits = append(hits, Hit{
				RuleID: r.id, RuleName: r.name,
				EnvironmentID: d.EnvironmentID, Environment: d.Environment,
				NodeUUID: d.NodeUUID, Entity: d.NodeUUID + ":" + d.Baseline,
				Detail:          driftDetail(d),
				CooldownMinutes: r.cooldownMinutes, GroupBy: r.groupBy, DigestMinutes: r.digestMinutes,
				Channels: r.channels,
			})
		}
	}
	return hits
}

// driftDetail is one line, for example
// "gpu-node-29 (gpu): driver 550.54 (expected 560.35.*)". Values come from
// nodes, so control characters are removed.
func driftDetail(d BaselineDrift) string {
	host := d.Hostname
	if host == "" {
		host = d.NodeUUID
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s): ", host, d.Baseline)
	if len(d.Differences) == 0 {
		b.WriteString(d.Reason)
	}
	for i, diff := range d.Differences {
		if i > 0 {
			b.WriteString("; ")
		}
		found := diff.Found
		if found == "" {
			found = "(empty)"
		}
		expected := strings.Join(diff.Expected[:min(len(diff.Expected), maxExpectedInDetail)], ", ")
		if extra := len(diff.Expected) - maxExpectedInDetail; extra > 0 {
			expected += fmt.Sprintf(", +%d more", extra)
		}
		fmt.Fprintf(&b, "%s %s (expected %s)", diff.Column, found, expected)
	}
	return truncateDetail(oneLine(b.String()))
}
