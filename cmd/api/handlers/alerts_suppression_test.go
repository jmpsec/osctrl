package handlers

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/stretchr/testify/require"
)

func TestAlertSilenceCRUDRoundTrip(t *testing.T) {
	h := setupAlertsHandler(t)
	now := time.Now().UTC()

	rr := call(t, h.AlertSilencesCreateHandler, http.MethodPost, "/api/v1/alerts/silences", map[string]any{
		"environment_id": 10,
		"rule_id":        7,
		"node_uuid":      "NODE-A",
		"reason":         "monthly patching",
		"ends_at":        now.Add(time.Hour).Format(time.RFC3339),
	})
	require.Equal(t, http.StatusCreated, rr.Code)
	var created alertSilenceDTO
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &created))
	require.Equal(t, "alice", created.Owner, "owner defaults to the authenticated user")
	require.True(t, created.Active)
	require.Equal(t, uint(10), created.EnvironmentID)

	rr = call(t, h.AlertSilencesListHandler, http.MethodGet, "/api/v1/alerts/silences", nil)
	require.Equal(t, http.StatusOK, rr.Code)
	var list []alertSilenceDTO
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &list))
	require.Len(t, list, 1)

	rr = callWithID(t, h.AlertSilenceGetHandler, http.MethodGet, "/api/v1/alerts/silences/1", created.ID, nil)
	require.Equal(t, http.StatusOK, rr.Code)

	rr = callWithID(t, h.AlertSilencesDeleteHandler, http.MethodDelete, "/api/v1/alerts/silences/1", created.ID, nil)
	require.Equal(t, http.StatusOK, rr.Code)
	rr = callWithID(t, h.AlertSilenceGetHandler, http.MethodGet, "/api/v1/alerts/silences/1", created.ID, nil)
	require.Equal(t, http.StatusNotFound, rr.Code)
}

func TestAlertSilenceValidationErrors(t *testing.T) {
	h := setupAlertsHandler(t)
	now := time.Now().UTC()

	for name, body := range map[string]map[string]any{
		"missing end": {"reason": "x"},
		"past end":    {"reason": "x", "ends_at": now.Add(-time.Hour).Format(time.RFC3339)},
		"bad time":    {"reason": "x", "ends_at": "tomorrow"},
		"no reason":   {"ends_at": now.Add(time.Hour).Format(time.RFC3339)},
	} {
		rr := call(t, h.AlertSilencesCreateHandler, http.MethodPost, "/api/v1/alerts/silences", body)
		require.Equal(t, http.StatusBadRequest, rr.Code, name)
	}
}

// A silence can be scoped by tag. The tag has to exist; the response and
// the lists carry its name so no client has to resolve the ID itself, and
// a tag deleted afterwards leaves the ID in place with the name gone.
func TestAlertSilenceTagScope(t *testing.T) {
	h := setupAlertsHandler(t)
	now := time.Now().UTC()
	tag := tags.AdminTag{Name: "patching", EnvironmentID: 10}
	require.NoError(t, h.Alerts.DB.Create(&tag).Error)

	rr := call(t, h.AlertSilencesCreateHandler, http.MethodPost, "/api/v1/alerts/silences", map[string]any{
		"tag_id": 999, "reason": "x", "ends_at": now.Add(time.Hour).Format(time.RFC3339),
	})
	require.Equal(t, http.StatusBadRequest, rr.Code)
	require.Contains(t, rr.Body.String(), "tag 999 does not exist")

	rr = call(t, h.AlertSilencesCreateHandler, http.MethodPost, "/api/v1/alerts/silences", map[string]any{
		"tag_id": tag.ID, "reason": "patch window", "ends_at": now.Add(time.Hour).Format(time.RFC3339),
	})
	require.Equal(t, http.StatusCreated, rr.Code)
	var created alertSilenceDTO
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &created))
	require.Equal(t, tag.ID, created.TagID)
	require.Equal(t, "patching", created.TagName)

	list := func() alertSilenceDTO {
		rr := call(t, h.AlertSilencesListHandler, http.MethodGet, "/api/v1/alerts/silences", nil)
		require.Equal(t, http.StatusOK, rr.Code)
		var rows []alertSilenceDTO
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &rows))
		require.Len(t, rows, 1)
		return rows[0]
	}
	require.Equal(t, "patching", list().TagName)

	// Deleting a tag removes its row. The silence keeps the ID so it stays
	// identifiable, and the empty name tells clients the tag is gone.
	require.NoError(t, h.Alerts.DB.Unscoped().Delete(&tag).Error)
	after := list()
	require.Equal(t, tag.ID, after.TagID)
	require.Empty(t, after.TagName)
}

func TestAlertAcknowledgementCRUDRoundTrip(t *testing.T) {
	h := setupAlertsHandler(t)
	now := time.Now().UTC()

	rr := call(t, h.AlertAcknowledgementsCreateHandler, http.MethodPost, "/api/v1/alerts/acknowledgements", map[string]any{
		"environment_id": 10,
		"rule_id":        7,
		"entity":         "NODE-A:q",
		"note":           "looking into it",
		"expires_at":     now.Add(time.Hour).Format(time.RFC3339),
	})
	require.Equal(t, http.StatusCreated, rr.Code)
	var created alertAcknowledgementDTO
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &created))
	require.Equal(t, "alice", created.Owner)
	require.True(t, created.Active)

	rr = call(t, h.AlertAcknowledgementsListHandler, http.MethodGet, "/api/v1/alerts/acknowledgements", nil)
	require.Equal(t, http.StatusOK, rr.Code)
	var list []alertAcknowledgementDTO
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &list))
	require.Len(t, list, 1)

	rr = callWithID(t, h.AlertAcknowledgementGetHandler, http.MethodGet, "/api/v1/alerts/acknowledgements/1", created.ID, nil)
	require.Equal(t, http.StatusOK, rr.Code)

	rr = callWithID(t, h.AlertAcknowledgementsDeleteHandler, http.MethodDelete, "/api/v1/alerts/acknowledgements/1", created.ID, nil)
	require.Equal(t, http.StatusOK, rr.Code)
	rr = callWithID(t, h.AlertAcknowledgementGetHandler, http.MethodGet, "/api/v1/alerts/acknowledgements/1", created.ID, nil)
	require.Equal(t, http.StatusNotFound, rr.Code)
}

func TestAlertAcknowledgementValidationErrors(t *testing.T) {
	h := setupAlertsHandler(t)
	now := time.Now().UTC()

	for name, body := range map[string]map[string]any{
		"missing rule": {"expires_at": now.Add(time.Hour).Format(time.RFC3339)},
		"past expiry":  {"rule_id": 7, "expires_at": now.Add(-time.Hour).Format(time.RFC3339)},
		"bad time":     {"rule_id": 7, "expires_at": "soon"},
	} {
		rr := call(t, h.AlertAcknowledgementsCreateHandler, http.MethodPost, "/api/v1/alerts/acknowledgements", body)
		require.Equal(t, http.StatusBadRequest, rr.Code, name)
	}
}

func TestAlertSuppressionPermissions(t *testing.T) {
	h := setupAlertsHandler(t)
	require.Equal(t, http.StatusForbidden, callAs(t, h.AlertSilencesListHandler, "bob", http.MethodGet, "/api/v1/alerts/silences").Code)
	require.Equal(t, http.StatusForbidden, callAs(t, h.AlertAcknowledgementsListHandler, "bob", http.MethodGet, "/api/v1/alerts/acknowledgements").Code)

	h.Alerts = nil
	require.Equal(t, http.StatusServiceUnavailable, callAs(t, h.AlertSilencesListHandler, "alice", http.MethodGet, "/api/v1/alerts/silences").Code)
}
