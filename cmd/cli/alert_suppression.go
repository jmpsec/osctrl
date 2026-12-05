package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/pkg/alerts"
	"github.com/jmpsec/osctrl/pkg/apiclient"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/olekukonko/tablewriter"
	"github.com/urfave/cli/v3"
)

// alert_suppression.go — silence and acknowledgement actions behind the
// `alert` command group (see alert.go). DB mode calls the same manager the
// API handlers use, so validation, defaults and audit text match; API mode
// calls the REST API.
//
// Unlike rules and channels, suppressions need no `alert apply`: every
// osctrl-tls replica reads them from the shared database before the
// cooldown claim.

// alertSilenceToJSON is the API's silence DTO for a stored row.
func alertSilenceToJSON(s alerts.AlertSilence, names map[uint]string, now time.Time) apiclient.AlertSilenceJSON {
	return apiclient.AlertSilenceJSON{
		ID: s.ID, CreatedAt: s.CreatedAt.Format(time.RFC3339),
		EnvironmentID: s.EnvironmentID, RuleID: s.RuleID, TagID: s.TagID, TagName: names[s.TagID],
		NodeUUID: s.NodeUUID, Entity: s.Entity,
		Owner: s.Owner, Reason: s.Reason,
		StartsAt: s.StartsAt.Format(time.RFC3339), EndsAt: s.EndsAt.Format(time.RFC3339),
		Active: !now.Before(s.StartsAt) && now.Before(s.EndsAt),
	}
}

// alertSilenceTagIDs returns the distinct tag IDs a set of silences names.
func alertSilenceTagIDs(rows []alerts.AlertSilence) []uint {
	seen := make(map[uint]bool)
	var ids []uint
	for _, r := range rows {
		if r.TagID != 0 && !seen[r.TagID] {
			seen[r.TagID] = true
			ids = append(ids, r.TagID)
		}
	}
	return ids
}

// alertAcknowledgementToJSON is the API's acknowledgement DTO for a stored row.
func alertAcknowledgementToJSON(a alerts.AlertAcknowledgement, now time.Time) apiclient.AlertAcknowledgementJSON {
	return apiclient.AlertAcknowledgementJSON{
		ID: a.ID, CreatedAt: a.CreatedAt.Format(time.RFC3339),
		EnvironmentID: a.EnvironmentID, RuleID: a.RuleID, NodeUUID: a.NodeUUID, Entity: a.Entity,
		Owner: a.Owner, Note: a.Note,
		ExpiresAt: a.ExpiresAt.Format(time.RFC3339),
		Active:    now.Before(a.ExpiresAt),
	}
}

// alertDays matches a duration written in days ("7d", "1.5d"), which
// time.ParseDuration does not accept.
var alertDays = regexp.MustCompile(`^(\d+(?:\.\d+)?)\s*d$`)

// parseAlertDuration reads a relative duration in Go units ("90m", "2h")
// or in days ("7d"). ok is false when raw is not a duration.
func parseAlertDuration(raw string) (d time.Duration, ok bool) {
	if m := alertDays.FindStringSubmatch(raw); m != nil {
		days, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			return 0, false
		}
		return time.Duration(days * 24 * float64(time.Hour)), true
	}
	d, err := time.ParseDuration(raw)
	return d, err == nil
}

// parseAlertTimeFlag reads a suppression time flag. It accepts a duration
// from now ("90m", "2h", "7d") or an RFC3339 timestamp ("2026-12-06T02:00:00Z").
func parseAlertTimeFlag(flag, raw string, now time.Time) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, fmt.Errorf("%s is required", flag)
	}
	if d, ok := parseAlertDuration(raw); ok {
		if d <= 0 {
			return time.Time{}, fmt.Errorf("%s must be in the future: a duration such as 2h or 7d, or an RFC3339 timestamp", flag)
		}
		return now.Add(d), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s must be a duration such as 2h or 7d, or an RFC3339 timestamp: %q is neither", flag, raw)
	}
	return t.UTC(), nil
}

// printAlertRows prints suppression rows in the selected output format:
// the wire DTO for json, plain columns for csv and the table.
func printAlertRows[T any](rows []T, header []string, toRow func(T) []string, what string) error {
	switch formatFlag {
	case jsonFormat:
		raw, err := json.Marshal(rows)
		if err != nil {
			return fmt.Errorf("error marshaling - %w", err)
		}
		fmt.Println(string(raw))
	case csvFormat:
		data := [][]string{header}
		for _, r := range rows {
			data = append(data, toRow(r))
		}
		w := csv.NewWriter(os.Stdout)
		if err := w.WriteAll(data); err != nil {
			return fmt.Errorf("error writing csv - %w", err)
		}
	default:
		table := tablewriter.NewWriter(os.Stdout)
		table.Header(stringSliceToAnySlice(header)...)
		if len(rows) > 0 {
			fmt.Printf("Existing %s (%d):\n", what, len(rows))
			for _, r := range rows {
				if err := table.Append(toRow(r)); err != nil {
					return fmt.Errorf("error appending row - %w", err)
				}
			}
		} else {
			fmt.Printf("No %s\n", what)
		}
		if err := table.Render(); err != nil {
			return fmt.Errorf("error rendering table - %w", err)
		}
	}
	return nil
}

// alertScopeRule renders the rule column: 0 widens a silence to every rule.
func alertScopeRule(ruleID uint) string {
	if ruleID == 0 {
		return "all"
	}
	return strconv.FormatUint(uint64(ruleID), 10)
}

// ───────────────────────────── silences ─────────────────────────────

func alertSilencesList(ctx context.Context, cmd *cli.Command) error {
	var envID *uint
	if cmd.IsSet("environment") {
		id := cmd.Uint("environment")
		envID = &id
	}
	silences := []apiclient.AlertSilenceJSON{}
	if dbFlag {
		mgr, err := alertsDBManager()
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		rows, err := mgr.ListSilences(envID)
		if err != nil {
			return fmt.Errorf("error listing alert silences - %w", err)
		}
		names, err := mgr.TagNames(alertSilenceTagIDs(rows))
		if err != nil {
			return fmt.Errorf("error resolving alert silence tags - %w", err)
		}
		now := time.Now()
		for _, row := range rows {
			silences = append(silences, alertSilenceToJSON(row, names, now))
		}
	} else if apiFlag {
		var err error
		if silences, err = osctrlAPI.GetAlertSilences(envID); err != nil {
			return fmt.Errorf("%w", err)
		}
	}
	header := []string{"ID", "Rule", "Tag", "Env", "Node", "Entity", "Owner", "Reason", "Starts", "Ends", "Active"}
	return printAlertRows(silences, header, func(s apiclient.AlertSilenceJSON) []string {
		return []string{
			strconv.FormatUint(uint64(s.ID), 10), alertScopeRule(s.RuleID), alertScopeTag(s.TagID, s.TagName),
			strconv.FormatUint(uint64(s.EnvironmentID), 10), s.NodeUUID, s.Entity, s.Owner, s.Reason,
			s.StartsAt, s.EndsAt, boolTag(s.Active),
		}
	}, "alert silences")
}

// alertScopeTag renders the tag column: "-" when the silence is not
// narrowed by a tag, the name when it resolves, and the ID of a tag that
// has since been deleted.
func alertScopeTag(id uint, name string) string {
	switch {
	case id == 0:
		return "-"
	case name == "":
		return fmt.Sprintf("#%d", id)
	}
	return name
}

// alertTagID resolves a tag name to the ID a silence is scoped by. With an
// environment chosen, the name is looked up in that environment (tag names
// are unique per environment); otherwise it must be unique across every
// environment the caller can see.
func alertTagID(name string, envID uint) (uint, error) {
	var found []tags.AdminTag
	if dbFlag {
		q := db.Conn.Where("name = ?", name)
		if envID != 0 {
			q = q.Where("environment_id = ?", envID)
		}
		if err := q.Find(&found).Error; err != nil {
			return 0, fmt.Errorf("error looking up tag %q - %w", name, err)
		}
	} else if apiFlag {
		all, err := osctrlAPI.GetAllTags()
		if err != nil {
			return 0, fmt.Errorf("%w", err)
		}
		for _, t := range all {
			if t.Name == name && (envID == 0 || t.EnvironmentID == envID) {
				found = append(found, t)
			}
		}
	}
	switch len(found) {
	case 0:
		return 0, fmt.Errorf("tag %q does not exist", name)
	case 1:
		return found[0].ID, nil
	}
	return 0, fmt.Errorf("tag %q exists in %d environments; pass --environment to pick one", name, len(found))
}

func alertSilenceCreate(ctx context.Context, cmd *cli.Command) error {
	reason := strings.TrimSpace(cmd.String("reason"))
	if reason == "" {
		return fmt.Errorf("--reason is required")
	}
	now := time.Now()
	endsAt, err := parseAlertTimeFlag("--ends", cmd.String("ends"), now)
	if err != nil {
		return err
	}
	var startsAt time.Time
	if raw := cmd.String("starts"); strings.TrimSpace(raw) != "" {
		if startsAt, err = parseAlertTimeFlag("--starts", raw, now); err != nil {
			return err
		}
	}
	var tagID uint
	if tagName := strings.TrimSpace(cmd.String("tag")); tagName != "" {
		var err error
		if tagID, err = alertTagID(tagName, cmd.Uint("environment")); err != nil {
			return err
		}
	}
	silence := alerts.AlertSilence{
		EnvironmentID: cmd.Uint("environment"),
		RuleID:        cmd.Uint("rule"),
		TagID:         tagID,
		NodeUUID:      strings.TrimSpace(cmd.String("node-uuid")),
		Entity:        strings.TrimSpace(cmd.String("entity")),
		Owner:         strings.TrimSpace(cmd.String("owner")),
		Reason:        reason,
		StartsAt:      startsAt,
		EndsAt:        endsAt,
	}
	if dbFlag {
		mgr, err := alertsDBManager()
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		// The API fills a blank owner with the authenticated user; DB mode
		// has no session, so it records who ran the command.
		if silence.Owner == "" {
			silence.Owner = getShellUsername()
		}
		row, err := mgr.CreateSilence(silence)
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		alertAudit(fmt.Sprintf("created alert silence %d (env %d, rule %d)", row.ID, row.EnvironmentID, row.RuleID))
		fmt.Printf("✅ Created alert silence %d — it applies at once on every osctrl-tls replica\n", row.ID)
	} else if apiFlag {
		row, err := osctrlAPI.CreateAlertSilence(silence)
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		fmt.Printf("✅ Created alert silence %d — it applies at once on every osctrl-tls replica\n", row.ID)
	}
	return nil
}

func alertSilenceDelete(ctx context.Context, cmd *cli.Command) error {
	id := cmd.Uint("id")
	if id == 0 {
		return fmt.Errorf("--id is required")
	}
	if dbFlag {
		mgr, err := alertsDBManager()
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		if err := mgr.DeleteSilence(id); err != nil {
			return fmt.Errorf("%w", err)
		}
		alertAudit(fmt.Sprintf("revoked alert silence %d", id))
	} else if apiFlag {
		if err := osctrlAPI.DeleteAlertSilence(id); err != nil {
			return fmt.Errorf("%w", err)
		}
	}
	fmt.Printf("✅ Revoked alert silence %d — the row is kept for audit\n", id)
	return nil
}

// ─────────────────────────── acknowledgements ───────────────────────────

func alertAcknowledgementsList(ctx context.Context, cmd *cli.Command) error {
	var envID *uint
	if cmd.IsSet("environment") {
		id := cmd.Uint("environment")
		envID = &id
	}
	acks := []apiclient.AlertAcknowledgementJSON{}
	if dbFlag {
		mgr, err := alertsDBManager()
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		rows, err := mgr.ListAcknowledgements(envID)
		if err != nil {
			return fmt.Errorf("error listing alert acknowledgements - %w", err)
		}
		now := time.Now()
		for _, row := range rows {
			acks = append(acks, alertAcknowledgementToJSON(row, now))
		}
	} else if apiFlag {
		var err error
		if acks, err = osctrlAPI.GetAlertAcknowledgements(envID); err != nil {
			return fmt.Errorf("%w", err)
		}
	}
	header := []string{"ID", "Rule", "Env", "Node", "Entity", "Owner", "Note", "Expires", "Active"}
	return printAlertRows(acks, header, func(a apiclient.AlertAcknowledgementJSON) []string {
		return []string{
			strconv.FormatUint(uint64(a.ID), 10), strconv.FormatUint(uint64(a.RuleID), 10),
			strconv.FormatUint(uint64(a.EnvironmentID), 10), a.NodeUUID, a.Entity, a.Owner, a.Note,
			a.ExpiresAt, boolTag(a.Active),
		}
	}, "alert acknowledgements")
}

func alertAcknowledgementCreate(ctx context.Context, cmd *cli.Command) error {
	ruleID := cmd.Uint("rule")
	if ruleID == 0 {
		return fmt.Errorf("--rule is required")
	}
	expiresAt, err := parseAlertTimeFlag("--expires", cmd.String("expires"), time.Now())
	if err != nil {
		return err
	}
	ack := alerts.AlertAcknowledgement{
		EnvironmentID: cmd.Uint("environment"),
		RuleID:        ruleID,
		NodeUUID:      strings.TrimSpace(cmd.String("node-uuid")),
		Entity:        strings.TrimSpace(cmd.String("entity")),
		Note:          strings.TrimSpace(cmd.String("note")),
		ExpiresAt:     expiresAt,
	}
	if dbFlag {
		mgr, err := alertsDBManager()
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		// The API always records the authenticated user as owner; DB mode
		// records who ran the command.
		ack.Owner = getShellUsername()
		row, err := mgr.CreateAcknowledgement(ack)
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		alertAudit(fmt.Sprintf("acknowledged alert rule %d (env %d, ack %d)", row.RuleID, row.EnvironmentID, row.ID))
		fmt.Printf("✅ Acknowledged alert rule %d (ack %d) — repeat alerts are muted until %s\n", row.RuleID, row.ID, row.ExpiresAt.Format(time.RFC3339))
	} else if apiFlag {
		row, err := osctrlAPI.CreateAlertAcknowledgement(ack)
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		fmt.Printf("✅ Acknowledged alert rule %d (ack %d) — repeat alerts are muted until %s\n", row.RuleID, row.ID, row.ExpiresAt)
	}
	return nil
}

func alertAcknowledgementDelete(ctx context.Context, cmd *cli.Command) error {
	id := cmd.Uint("id")
	if id == 0 {
		return fmt.Errorf("--id is required")
	}
	if dbFlag {
		mgr, err := alertsDBManager()
		if err != nil {
			return fmt.Errorf("%w", err)
		}
		if err := mgr.DeleteAcknowledgement(id); err != nil {
			return fmt.Errorf("%w", err)
		}
		alertAudit(fmt.Sprintf("cleared alert acknowledgement %d", id))
	} else if apiFlag {
		if err := osctrlAPI.DeleteAlertAcknowledgement(id); err != nil {
			return fmt.Errorf("%w", err)
		}
	}
	fmt.Printf("✅ Cleared alert acknowledgement %d — the row is kept for audit\n", id)
	return nil
}
