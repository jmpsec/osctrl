// Package alerts evaluates operator-defined rules against osquery log
// traffic and node state, and dispatches notifications through configured
// channels (email, webhooks, …).
//
// Design constraints (hot-path first):
//
//   - The ingest path never reads the database or Redis to decide whether
//     a log line matches. Rules are served from an immutable RuleSet
//     snapshot loaded at boot / refresh; a config change swaps the
//     snapshot atomically (copy-on-write), so matching is lock-free.
//   - Regexes are compiled once per snapshot. Matching over a decoded
//     batch is O(rules) with no allocations beyond the hit slice.
//   - Cooldown/dedupe state lives in Redis with a TTL equal to the rule's
//     cooldown window, and is consulted by the dispatch worker — never
//     by the ingest goroutine.
//
// Row conventions follow pkg/logsinks: EnvironmentID=0 means the rule
// applies globally to every environment; per-env rows override. Rules are
// stored per source type so the ingest hook only walks rules registered
// for the log type it just decoded.
package alerts

import (
	"time"

	"gorm.io/gorm"
)

// NoEnvironmentID is the sentinel for global (non-env-scoped) rows.
// Mirrors settings.NoEnvironmentID / logsinks.NoEnvironmentID.
const NoEnvironmentID uint = 0

// Sources a rule can watch. The ingest hook only evaluates rules whose
// Source matches the data it just decoded, so unrelated rules cost
// nothing on any given path.
const (
	// SourceResultLog watches osquery scheduled-query result logs.
	SourceResultLog = "result_log"
	// SourceStatusLog watches osquery daemon status logs.
	SourceStatusLog = "status_log"
	// SourceQueryLog watches on-demand distributed query results.
	SourceQueryLog = "query_log"
	// SourceNodeInactive fires when a node crosses the inactive
	// threshold. Evaluated by a periodic sweep, not the ingest path.
	SourceNodeInactive = "node_inactive"
	// SourceNodeRecovered fires when a previously inactive node is
	// seen again. Evaluated by the same sweep.
	SourceNodeRecovered = "node_recovered"
	// SourceVulnFinding fires when vulnerability monitoring records a new
	// confirmed finding at or above the rule's VulnMinSeverity. Evaluated
	// by the vulnerability watcher, not the ingest path.
	SourceVulnFinding = "vuln_finding"
	// SourceBaselineDrift fires when a node enters drifted for a declared
	// baseline. Evaluated by the baseline sweep in osctrl-tls; MatchValue is
	// an exact baseline name, empty for every baseline.
	SourceBaselineDrift = "baseline_drift"
	// SourceSantaEvent watches Santa execution events uploaded to the Santa
	// sync endpoint. Matched like log text, on the event's fields.
	SourceSantaEvent = "santa_event"
	// SourceSantaFileAccess watches Santa file access events (violations of
	// MDM-deployed file access rules), matched on their fields.
	SourceSantaFileAccess = "santa_file_access"
)

// Match types. Substring is the operator default — regex is opt-in
// because an author-supplied pattern is a DoS vector otherwise.
const (
	MatchTypeSubstring = "substring"
	MatchTypeRegex     = "regex"
)

// Grouping dimensions. The dimension is the part of a hit that the
// cooldown/digest key keeps apart, so narrowing it collapses more hits
// into one notification.
const (
	// GroupByDetail keys on rule + entity + match detail (the original
	// behavior): two different suspicious paths on one node alert apart.
	GroupByDetail = "detail"
	// GroupByEntity keys on rule + entity: different details of the same
	// entity collapse.
	GroupByEntity = "entity"
	// GroupByNode keys on rule + node: every match on one node collapses,
	// across entities.
	GroupByNode = "node"
	// GroupByRule keys on the rule only: one notification per rule and
	// window, fleet-wide.
	GroupByRule = "rule"
)

// MaxDigestMinutes bounds a rule's digest window. A day is long enough to
// batch a noisy rule without letting a digest sit unreported for so long
// that it stops being useful.
const MaxDigestMinutes = 1440

// AlertRule is one operator-defined alert. Name + EnvironmentID are
// unique together (gorm composite index below), mirroring saved
// queries and log sinks.
type AlertRule struct {
	gorm.Model
	Name          string `gorm:"uniqueIndex:idx_alert_rules_unique"`
	EnvironmentID uint   `gorm:"uniqueIndex:idx_alert_rules_unique"`
	// Source is one of the Source* constants.
	Source string `gorm:"index;size:32"`
	// NodeUUID optionally scopes the rule to a single node. When set:
	// log-matching rules only match entries whose hostIdentifier equals
	// it, and node-state rules only fire for that node. Empty = all
	// nodes in scope (the original behavior).
	NodeUUID string `gorm:"size:64;index"`
	// MatchType is MatchTypeSubstring or MatchTypeRegex.
	MatchType string `gorm:"size:16"`
	// MatchField scopes the match to one column ("message" for status
	// logs, a column name for result/query logs). Empty = any field.
	MatchField string `gorm:"size:128"`
	// MatchValue is the substring or regex pattern.
	MatchValue string `gorm:"type:text"`
	// StatusSeverity filters status-log rules: "error", "warning" or
	// "any". Only consulted when Source == SourceStatusLog.
	StatusSeverity string `gorm:"size:16;default:any"`
	// VulnMinSeverity is the threshold of SourceVulnFinding rules: one of
	// the VulnMin* constants. Ignored by every other source.
	VulnMinSeverity string `gorm:"size:16"`
	// CooldownMinutes suppresses repeat notifications for the same
	// rule+entity within this window. 0 = alert on every match (subject
	// to the global default cooldown).
	CooldownMinutes int `gorm:"default:0"`
	// GroupBy selects the dimensions of the cooldown/digest key: detail
	// (default), entity, node or rule. Empty means detail.
	GroupBy string `gorm:"size:16;default:detail"`
	// DigestMinutes, when greater than zero, buffers matching hits for
	// this many minutes and sends one summarized notification instead of
	// alerting on each one. 0 = notify immediately (subject to cooldown).
	DigestMinutes int `gorm:"default:0"`
	// ChannelIDs is a JSON-encoded array of alert_channel IDs. Empty
	// array = no channels yet; the rule matches but nothing is sent.
	ChannelIDs string `gorm:"type:text"`
	Enabled    bool
	Info       string
}

// TableName overrides the default table name.
func (AlertRule) TableName() string { return "alert_rules" }

// AlertChannel is one notification destination. Type + Config follow
// the logsinks pattern: Config is a JSON blob validated against the
// channel Registry (Stage 3); the typed form schema ships with the
// Registry so the SPA renders it generically.
type AlertChannel struct {
	gorm.Model
	Name          string `gorm:"uniqueIndex:idx_alert_channels_unique"`
	EnvironmentID uint   `gorm:"uniqueIndex:idx_alert_channels_unique"`
	// Type is the Registry key: "email", "webhook", …
	Type string `gorm:"index;size:32"`
	// Config is a JSON blob whose shape depends on Type.
	Config  string `gorm:"type:text"`
	Enabled bool
	Info    string
}

// TableName overrides the default table name.
func (AlertChannel) TableName() string { return "alert_channels" }

// Outcomes recorded on alert_history rows. A dispatched row is a real
// notification; the other two record a hit that an operator workflow
// suppressed, so the acknowledgement/silence leaves a visible trail.
const (
	HistoryOutcomeDispatched   = "dispatched"
	HistoryOutcomeAcknowledged = "acknowledged"
	HistoryOutcomeSilenced     = "silenced"
)

// AlertHistory records every notification the system sent, for the
// "recent alerts" view and for auditing. Written only by the dispatch
// worker (off the hot path); reads happen through the management API.
type AlertHistory struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `json:"created_at"`
	// RuleID / ChannelID are denormalized as uint rather than FKs so
	// deleting a rule or channel does not cascade-delete history.
	RuleID      uint   `gorm:"index" json:"rule_id"`
	RuleName    string `gorm:"size:128" json:"rule_name"`
	ChannelID   uint   `gorm:"index" json:"channel_id"`
	ChannelName string `gorm:"size:128" json:"channel_name"`
	Environment string `gorm:"size:64;index" json:"environment"`
	NodeUUID    string `gorm:"size:64;index" json:"node_uuid"`
	// Entity is what matched: a hostname, a query name, or "node" for
	// inactive/recovered rules. Part of the Redis dedupe key.
	Entity string `gorm:"size:256" json:"entity"`
	// Detail is the rendered match context (bounded at match time).
	Detail string `gorm:"type:text" json:"detail"`
	// Outcome is HistoryOutcomeDispatched for a delivered notification, or
	// HistoryOutcomeAcknowledged / HistoryOutcomeSilenced for a hit that a
	// workflow suppressed before any channel was contacted.
	Outcome string `gorm:"size:32;index;default:dispatched" json:"outcome"`
	// SuppressedBy names the acknowledgement or silence owner, so the
	// history view shows who muted the alert.
	SuppressedBy string `gorm:"size:128" json:"suppressed_by,omitempty"`
	// DigestCount is how many hits one digest notification summarized, and
	// DigestMinutes is the rule's digest window at dispatch time. Both are
	// zero for an ordinary notification.
	DigestCount   int `gorm:"default:0" json:"digest_count,omitempty"`
	DigestMinutes int `gorm:"default:0" json:"digest_minutes,omitempty"`
}

// TableName overrides the default table name.
func (AlertHistory) TableName() string { return "alert_history" }

// AlertSilence suppresses matching notifications during a time window.
// It is also the maintenance-window mechanism: starts_at/ends_at define the
// window, and the scope columns narrow which hits it covers. Empty scope
// fields widen the match, so RuleID=0 covers every rule and NodeUUID="" every
// node.
type AlertSilence struct {
	gorm.Model
	EnvironmentID uint   `gorm:"index" json:"environment_id"`
	RuleID        uint   `gorm:"index" json:"rule_id"`
	NodeUUID      string `gorm:"size:64;index" json:"node_uuid"`
	// TagID narrows the silence to nodes carrying this tag (admin_tags.id).
	// 0 = every node in scope. A deleted tag matches nothing, so a stale
	// silence cannot keep muting the nodes that carried it.
	TagID    uint      `gorm:"index" json:"tag_id"`
	Entity   string    `gorm:"size:256" json:"entity"`
	Owner    string    `gorm:"size:128;not null" json:"owner"`
	Reason   string    `gorm:"type:text" json:"reason"`
	StartsAt time.Time `gorm:"not null" json:"starts_at"`
	EndsAt   time.Time `gorm:"not null;index" json:"ends_at"`
}

// TableName overrides the default table name.
func (AlertSilence) TableName() string { return "alert_silences" }

// AlertAcknowledgement records that an operator took ownership of one alert
// (a rule, optionally narrowed by node/entity) and suppresses repeat
// notifications until expires_at. Rows are retained after expiry for audit.
type AlertAcknowledgement struct {
	gorm.Model
	EnvironmentID uint      `gorm:"index" json:"environment_id"`
	RuleID        uint      `gorm:"index;not null" json:"rule_id"`
	NodeUUID      string    `gorm:"size:64;index" json:"node_uuid"`
	Entity        string    `gorm:"size:256" json:"entity"`
	Owner         string    `gorm:"size:128;not null" json:"owner"`
	Note          string    `gorm:"type:text" json:"note"`
	ExpiresAt     time.Time `gorm:"not null;index" json:"expires_at"`
}

// TableName overrides the default table name.
func (AlertAcknowledgement) TableName() string { return "alert_acknowledgements" }

// osquery status-log severities (matching osquery's internal levels):
// 0=INFO, 1=WARNING, 2=ERROR. Used by the status-log matcher filter.
const (
	osquerySeverityInfo    = 0
	osquerySeverityWarning = 1
	osquerySeverityError   = 2
)
