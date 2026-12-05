package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/alerts"
	"github.com/jmpsec/osctrl/pkg/apiclient"
	"github.com/jmpsec/osctrl/pkg/auditlog"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/stretchr/testify/require"
)

// Both suppression workflows exist in both modes: `--db` writes through the
// same manager the API handlers call, `--api` through the handlers themselves,
// against one sqlite database. Tests compare the rows each mode lists.

func alertSilenceList(t *testing.T, run func(...string) (string, error), extra ...string) []apiclient.AlertSilenceJSON {
	t.Helper()
	out, err := run(append([]string{"-o", "json", "alert", "silences"}, extra...)...)
	require.NoError(t, err)
	var silences []apiclient.AlertSilenceJSON
	require.NoError(t, json.Unmarshal([]byte(out), &silences))
	return silences
}

func alertAckList(t *testing.T, run func(...string) (string, error), extra ...string) []apiclient.AlertAcknowledgementJSON {
	t.Helper()
	out, err := run(append([]string{"-o", "json", "alert", "acks"}, extra...)...)
	require.NoError(t, err)
	var acks []apiclient.AlertAcknowledgementJSON
	require.NoError(t, json.Unmarshal([]byte(out), &acks))
	return acks
}

func TestAlertSilencesParity(t *testing.T) {
	rig := newParityRig(t)
	// A future window: scheduled, not active, identical in both modes.
	starts, ends := "2030-06-01T02:00:00Z", "2030-06-01T06:00:00Z"
	create := func(run func(...string) (string, error), reason string) {
		out, err := run("alert", "silence-create", "--reason", reason, "--starts", starts, "--ends", ends,
			"--environment", "1", "--rule", "3", "--node-uuid", "N-1", "--entity", "N-1:files", "--owner", "alice")
		require.NoError(t, err)
		require.Contains(t, out, "Created alert silence")
	}
	create(rig.RunDB, "db window")
	create(rig.RunAPI, "api window")
	for _, run := range []func(...string) (string, error){rig.RunDB, rig.RunAPI} {
		silences := alertSilenceList(t, run)
		require.Len(t, silences, 2)
		byReason := map[string]apiclient.AlertSilenceJSON{}
		for _, s := range silences {
			byReason[s.Reason] = s
		}
		a, b := byReason["db window"], byReason["api window"]
		require.NotZero(t, a.ID)
		require.NotZero(t, b.ID)
		// Only the ID, the creation time and the per-mode reason differ.
		a.ID, a.CreatedAt, a.Reason, b.ID, b.CreatedAt, b.Reason = 0, "", "", 0, "", ""
		require.Equal(t, a, b)
		require.Equal(t, uint(3), a.RuleID)
		require.Equal(t, uint(1), a.EnvironmentID)
		require.Equal(t, "alice", a.Owner)
		require.Equal(t, "N-1", a.NodeUUID)
		require.Equal(t, "N-1:files", a.Entity)
		require.Equal(t, starts, a.StartsAt)
		require.Equal(t, ends, a.EndsAt)
		// starts_at is in the future: the server reports it as not yet active.
		require.False(t, a.Active)
		// The env filter reaches both modes.
		require.Len(t, alertSilenceList(t, run, "--environment", "1"), 2)
		require.Empty(t, alertSilenceList(t, run, "--environment", "9"))
	}
	// Revoke: one per mode, gone from both views.
	_, err := rig.RunDB("alert", "silence-delete", "--id", "1")
	require.NoError(t, err)
	_, err = rig.RunAPI("alert", "silence-delete", "--id", "2")
	require.NoError(t, err)
	require.Empty(t, alertSilenceList(t, rig.RunDB))
	require.Empty(t, alertSilenceList(t, rig.RunAPI))
	// Revoking soft-deletes: both rows stay in the database for audit.
	var kept int64
	require.NoError(t, rig.DB.Unscoped().Model(&alerts.AlertSilence{}).Count(&kept).Error)
	require.Equal(t, int64(2), kept)
	// Missing silence: an error in both modes.
	_, err = rig.RunDB("alert", "silence-delete", "--id", "77")
	require.ErrorIs(t, err, alerts.ErrSilenceNotFound)
	_, err = rig.RunAPI("alert", "silence-delete", "--id", "77")
	require.Error(t, err)
}

func TestAlertSilenceDefaultsAndRelativeEnd(t *testing.T) {
	rig := newParityRig(t)
	for _, mode := range []string{"db", "api"} {
		run := map[string]func(...string) (string, error){"db": rig.RunDB, "api": rig.RunAPI}[mode]
		_, err := run("alert", "silence-create", "--reason", "now-"+mode, "--ends", "2h", "--environment", "0")
		require.NoError(t, err)
		_, err = run("alert", "silence-create", "--reason", "week-"+mode, "--ends", "7d")
		require.NoError(t, err)
	}
	var rows []alerts.AlertSilence
	require.NoError(t, rig.DB.Order("id").Find(&rows).Error)
	require.Len(t, rows, 4)
	for _, row := range rows {
		_, mode, _ := strings.Cut(row.Reason, "-")
		switch {
		case strings.HasPrefix(row.Reason, "now-"):
			// --starts defaults to now and a relative --ends lands 2h ahead,
			// whichever mode computed it.
			require.WithinDuration(t, time.Now(), row.StartsAt, time.Minute, mode)
			require.WithinDuration(t, time.Now().Add(2*time.Hour), row.EndsAt, time.Minute, mode)
		case strings.HasPrefix(row.Reason, "week-"):
			// "7d" is accepted as a duration (time.ParseDuration alone refuses it).
			require.WithinDuration(t, time.Now().Add(7*24*time.Hour), row.EndsAt, time.Minute, mode)
			require.WithinDuration(t, time.Now(), row.StartsAt, time.Minute, mode)
		default:
			t.Fatalf("unexpected reason %q", row.Reason)
		}
		require.True(t, row.StartsAt.Before(row.EndsAt), mode)
		// A blank owner is filled in: the shell user in DB mode, the API
		// user ("admin") through the API.
		require.NotEmpty(t, row.Owner, mode)
		if mode == "api" {
			require.Equal(t, "admin", row.Owner)
		}
	}
	// Both default-started silences are active in both views.
	for _, run := range []func(...string) (string, error){rig.RunDB, rig.RunAPI} {
		silences := alertSilenceList(t, run)
		require.Len(t, silences, 4)
		for _, s := range silences {
			require.True(t, s.Active, s.Reason)
		}
	}
}

func TestAlertSilenceTagScopeParity(t *testing.T) {
	rig := newParityRig(t)
	// The same tag name in two environments, plus one that exists only in
	// environment 1: a name alone is not an identity.
	for _, tag := range []tags.AdminTag{
		{Name: "patching", EnvironmentID: 1},
		{Name: "patching", EnvironmentID: 2},
		{Name: "dr-drill", EnvironmentID: 1},
	} {
		require.NoError(t, rig.DB.Create(&tag).Error)
	}
	for _, run := range []func(...string) (string, error){rig.RunDB, rig.RunAPI} {
		_, err := run("alert", "silence-create", "--reason", "tagged window", "--tag", "dr-drill", "--ends", "2h")
		require.NoError(t, err)
		_, err = run("alert", "silence-create", "--reason", "env window", "--tag", "patching", "--environment", "2", "--ends", "2h")
		require.NoError(t, err)
	}
	for _, run := range []func(...string) (string, error){rig.RunDB, rig.RunAPI} {
		var dr, patching apiclient.AlertSilenceJSON
		for _, s := range alertSilenceList(t, run) {
			switch s.Reason {
			case "tagged window":
				dr = s
			case "env window":
				patching = s
			}
		}
		require.Equal(t, "dr-drill", dr.TagName)
		require.NotZero(t, dr.TagID)
		require.Equal(t, uint(2), patching.EnvironmentID)
		require.Equal(t, "patching", patching.TagName)
		// The same name in the other environment is a different tag.
		var other tags.AdminTag
		require.NoError(t, rig.DB.Where("name = ? AND environment_id = ?", "patching", 1).First(&other).Error)
		require.NotEqual(t, other.ID, patching.TagID)

		// A name alone does not pick between environments; a missing tag is
		// an error in both modes, and neither stores anything.
		_, err := run("alert", "silence-create", "--reason", "x", "--tag", "patching", "--ends", "2h")
		require.ErrorContains(t, err, "exists in 2 environments; pass --environment")
		_, err = run("alert", "silence-create", "--reason", "x", "--tag", "nope", "--ends", "2h")
		require.ErrorContains(t, err, `tag "nope" does not exist`)
	}
	var n int64
	require.NoError(t, rig.DB.Model(&alerts.AlertSilence{}).Count(&n).Error)
	require.Equal(t, int64(4), n)
	// The table renders the tag scope by name.
	out, err := rig.RunDB("-o", "csv", "alert", "silences")
	require.NoError(t, err)
	require.Contains(t, out, "dr-drill")
}

func TestAlertAcknowledgementsParity(t *testing.T) {
	rig := newParityRig(t)
	expires := "2031-03-04T12:30:00Z"
	for _, run := range []func(...string) (string, error){rig.RunDB, rig.RunAPI} {
		out, err := run("alert", "ack-create", "--rule", "5", "--expires", expires,
			"--environment", "1", "--node-uuid", "N-1", "--entity", "N-1:files", "--note", "on it")
		require.NoError(t, err)
		require.Contains(t, out, "Acknowledged alert rule 5")
	}
	for _, run := range []func(...string) (string, error){rig.RunDB, rig.RunAPI} {
		acks := alertAckList(t, run)
		require.Len(t, acks, 2)
		for _, a := range acks {
			require.NotZero(t, a.ID)
			// The owner is whoever acted: the API user through the API,
			// the shell user in DB mode. Never blank.
			require.NotEmpty(t, a.Owner)
			a.ID, a.CreatedAt, a.Owner = 0, "", ""
			require.Equal(t, apiclient.AlertAcknowledgementJSON{
				EnvironmentID: 1, RuleID: 5, NodeUUID: "N-1", Entity: "N-1:files",
				Note: "on it", ExpiresAt: expires, Active: true,
			}, a)
		}
		// The env filter reaches both modes.
		require.Len(t, alertAckList(t, run, "--environment", "1"), 2)
		require.Empty(t, alertAckList(t, run, "--environment", "9"))
	}
	var byOwner []string
	require.NoError(t, rig.DB.Model(&alerts.AlertAcknowledgement{}).Pluck("owner", &byOwner).Error)
	require.Contains(t, byOwner, "admin")
	// Clear: one per mode, gone from both views; the rows stay for audit.
	_, err := rig.RunDB("alert", "ack-delete", "--id", "1")
	require.NoError(t, err)
	_, err = rig.RunAPI("alert", "ack-delete", "--id", "2")
	require.NoError(t, err)
	require.Empty(t, alertAckList(t, rig.RunDB))
	require.Empty(t, alertAckList(t, rig.RunAPI))
	var kept int64
	require.NoError(t, rig.DB.Unscoped().Model(&alerts.AlertAcknowledgement{}).Count(&kept).Error)
	require.Equal(t, int64(2), kept)
	// Missing acknowledgement: an error in both modes.
	_, err = rig.RunDB("alert", "ack-delete", "--id", "77")
	require.ErrorIs(t, err, alerts.ErrAcknowledgementNotFound)
	_, err = rig.RunAPI("alert", "ack-delete", "--id", "77")
	require.Error(t, err)
}

func TestAlertAcknowledgementRelativeExpiry(t *testing.T) {
	rig := newParityRig(t)
	for _, run := range []func(...string) (string, error){rig.RunDB, rig.RunAPI} {
		_, err := run("alert", "ack-create", "--rule", "1", "--expires", "24h")
		require.NoError(t, err)
	}
	var rows []alerts.AlertAcknowledgement
	require.NoError(t, rig.DB.Order("id").Find(&rows).Error)
	require.Len(t, rows, 2)
	for _, row := range rows {
		require.WithinDuration(t, time.Now().Add(24*time.Hour), row.ExpiresAt, time.Minute)
		require.True(t, row.ExpiresAt.After(time.Now()))
	}
}

// Rejected input is a returned error in both modes (never os.Exit), the
// API's validation text survives the client, and nothing is stored.
func TestAlertSuppressionCreateInvalidIsErrorNotExit(t *testing.T) {
	rig := newParityRig(t)
	for _, run := range []func(...string) (string, error){rig.RunDB, rig.RunAPI} {
		_, err := run("alert", "silence-create", "--ends", "2h")
		require.ErrorContains(t, err, "--reason is required")
		_, err = run("alert", "silence-create", "--reason", "x")
		require.ErrorContains(t, err, "--ends is required")
		_, err = run("alert", "silence-create", "--reason", "x", "--ends", "tomorrow")
		require.ErrorContains(t, err, "must be a duration such as 2h or 7d, or an RFC3339 timestamp")
		_, err = run("alert", "silence-create", "--reason", "x", "--ends", "-2h")
		require.ErrorContains(t, err, "must be in the future")
		// With the default start (now) a past end is refused as "not after
		// start"; a window wholly in the past is refused as "not in the future".
		_, err = run("alert", "silence-create", "--reason", "x", "--ends", "2000-01-01T00:00:00Z")
		require.ErrorContains(t, err, "end time must be after start time")
		_, err = run("alert", "silence-create", "--reason", "x",
			"--starts", "1999-01-01T00:00:00Z", "--ends", "2000-01-01T00:00:00Z")
		require.ErrorContains(t, err, "end time must be in the future")
		_, err = run("alert", "silence-create", "--reason", "x",
			"--starts", "2030-06-02T00:00:00Z", "--ends", "2030-06-01T00:00:00Z")
		require.ErrorContains(t, err, "end time must be after start time")
		_, err = run("alert", "silence-delete")
		require.ErrorContains(t, err, "--id is required")

		_, err = run("alert", "ack-create", "--expires", "2h")
		require.ErrorContains(t, err, "--rule is required")
		_, err = run("alert", "ack-create", "--rule", "1")
		require.ErrorContains(t, err, "--expires is required")
		_, err = run("alert", "ack-create", "--rule", "1", "--expires", "soon")
		require.ErrorContains(t, err, "must be a duration such as 2h or 7d, or an RFC3339 timestamp")
		_, err = run("alert", "ack-create", "--rule", "1", "--expires", "1999-01-01T00:00:00Z")
		require.ErrorContains(t, err, "expiry must be in the future")
		_, err = run("alert", "ack-delete")
		require.ErrorContains(t, err, "--id is required")
	}
	var silences, acks int64
	require.NoError(t, rig.DB.Model(&alerts.AlertSilence{}).Count(&silences).Error)
	require.NoError(t, rig.DB.Model(&alerts.AlertAcknowledgement{}).Count(&acks).Error)
	require.Zero(t, silences)
	require.Zero(t, acks)
}

func TestParseAlertTimeFlag(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		raw, wantErr string
		want         time.Time
	}{
		{raw: "90m", want: now.Add(90 * time.Minute)},
		{raw: "2h", want: now.Add(2 * time.Hour)},
		{raw: "7d", want: now.Add(7 * 24 * time.Hour)},
		{raw: "1.5d", want: now.Add(36 * time.Hour)},
		{raw: "2030-06-01T02:00:00Z", want: time.Date(2030, 6, 1, 2, 0, 0, 0, time.UTC)},
		{raw: " 2030-06-01T02:00:00Z ", want: time.Date(2030, 6, 1, 2, 0, 0, 0, time.UTC)},
		{raw: "", wantErr: "--ends is required"},
		{raw: "tomorrow", wantErr: `--ends must be a duration such as 2h or 7d, or an RFC3339 timestamp: "tomorrow" is neither`},
		{raw: "2030-06-01 02:00", wantErr: "is neither"},
		{raw: "0h", wantErr: "--ends must be in the future"},
		{raw: "-2h", wantErr: "--ends must be in the future"},
		{raw: "0d", wantErr: "--ends must be in the future"},
	} {
		got, err := parseAlertTimeFlag("--ends", tc.raw, now)
		if tc.wantErr != "" {
			require.ErrorContains(t, err, tc.wantErr, tc.raw)
			continue
		}
		require.NoError(t, err, tc.raw)
		require.Equal(t, tc.want, got, tc.raw)
	}
}

// DB mode writes the same audit text the API handlers do, one line per action.
func TestAlertSuppressionAuditEntries(t *testing.T) {
	rig := newParityRig(t)
	for _, run := range []func(...string) (string, error){rig.RunDB, rig.RunAPI} {
		_, err := run("alert", "silence-create", "--reason", "patching", "--ends", "2h", "--environment", "1", "--owner", "alice")
		require.NoError(t, err)
		_, err = run("alert", "ack-create", "--rule", "3", "--expires", "2h", "--note", "on it")
		require.NoError(t, err)
	}
	_, err := rig.RunDB("alert", "silence-delete", "--id", "1")
	require.NoError(t, err)
	_, err = rig.RunAPI("alert", "silence-delete", "--id", "2")
	require.NoError(t, err)
	_, err = rig.RunDB("alert", "ack-delete", "--id", "1")
	require.NoError(t, err)
	_, err = rig.RunAPI("alert", "ack-delete", "--id", "2")
	require.NoError(t, err)

	var entries []auditlog.AuditLog
	require.NoError(t, rig.DB.Find(&entries).Error)
	var lines []string
	for _, e := range entries {
		if _, rest, ok := strings.Cut(e.Line, " performed settings action: "); ok {
			lines = append(lines, rest)
		}
	}
	for _, want := range []string{
		`created alert silence 1 (env 1, rule 0)`,
		`created alert silence 2 (env 1, rule 0)`,
		`revoked alert silence 1`,
		`revoked alert silence 2`,
		`acknowledged alert rule 3 (env 0, ack 1)`,
		`acknowledged alert rule 3 (env 0, ack 2)`,
		`cleared alert acknowledgement 1`,
		`cleared alert acknowledgement 2`,
	} {
		require.Contains(t, lines, want)
	}
	// The reason and note are operator text, not part of the audit line.
	for _, l := range lines {
		require.NotContains(t, l, "patching")
		require.NotContains(t, l, "on it")
	}
}
