package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/utils"
	"github.com/rs/zerolog/log"
)

type AutoArchiveRequest struct {
	// Days without a check-in after which nodes are archived: 7 to 3650, or 0 for off
	Days *int64 `json:"days" binding:"required" minimum:"0" maximum:"3650"`
}

// EnvironmentAutoArchiveHandler returns the auto-archive policy of an environment.
// @Summary Get environment auto-archive policy
// @Description Returns after how many days without a check-in nodes are archived (0 is off), how many nodes are past that now, and whether archiving is paused because no node checked in during the last day.
// @Tags environments
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param days query int false "Preview this many days (7 to 3650) instead of the saved policy"
// @Success 200 {object} nodes.AutoArchive
// @Failure 400 {object} types.ApiErrorResponse
// @Failure 401 {object} types.ApiErrorResponse
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 404 {object} types.ApiErrorResponse
// @Failure 500 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/environments/auto-archive/{env} [get]
func (h *HandlersApi) EnvironmentAutoArchiveHandler(w http.ResponseWriter, r *http.Request) {
	env, _, ok := h.inactivityEnvironment(w, r, users.AdminLevel)
	if !ok {
		return
	}
	var days int64
	var err error
	if preview := r.URL.Query().Get("days"); preview != "" {
		if days, err = strconv.ParseInt(preview, 10, 64); err == nil {
			err = settings.ValidateAutoArchiveDays(days)
		}
		if err != nil {
			apiErrorResponse(w, "invalid days", http.StatusBadRequest, err)
			return
		}
	} else if days, err = h.Settings.AutoArchiveDays(env.ID); err != nil {
		apiErrorResponse(w, "error reading auto-archive policy", http.StatusInternalServerError, err)
		return
	}
	h.autoArchiveResponse(w, env.ID, days)
}

// EnvironmentAutoArchiveSetHandler saves the auto-archive policy of an environment.
// @Summary Set environment auto-archive policy
// @Description Archives the nodes of an environment that did not check in for this many days, starting within the hour. An archived node is deleted. If it comes back, it enrolls again and gets its tags and history back.
// @Tags environments
// @Accept json
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param request body AutoArchiveRequest true "Days without a check-in: 7 to 3650, or 0 for off"
// @Success 200 {object} nodes.AutoArchive
// @Failure 400 {object} types.ApiErrorResponse
// @Failure 401 {object} types.ApiErrorResponse
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 404 {object} types.ApiErrorResponse
// @Failure 500 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/environments/auto-archive/{env} [put]
func (h *HandlersApi) EnvironmentAutoArchiveSetHandler(w http.ResponseWriter, r *http.Request) {
	env, ctx, ok := h.inactivityEnvironment(w, r, users.AdminLevel)
	if !ok {
		return
	}
	var body AutoArchiveRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&body)
	if err == nil && (body.Days == nil || decoder.Decode(new(any)) != io.EOF) {
		err = errors.New("provide one days integer")
	}
	if err == nil {
		err = settings.ValidateAutoArchiveDays(*body.Days)
	}
	if err != nil {
		apiErrorResponse(w, "invalid auto-archive policy: "+err.Error(), http.StatusBadRequest, err)
		return
	}
	before, err := h.Envs.SetAutoArchiveDays(env.ID, *body.Days)
	if err != nil {
		apiErrorResponse(w, "error updating auto-archive policy", http.StatusInternalServerError, err)
		return
	}
	h.AuditLog.EnvAction(ctx[ctxUser], fmt.Sprintf("auto_archive_days: %d -> %d", before, *body.Days), utils.GetIP(r), env.ID)
	h.autoArchiveResponse(w, env.ID, *body.Days)
}

func (h *HandlersApi) autoArchiveResponse(w http.ResponseWriter, envID uint, days int64) {
	status, err := h.Nodes.AutoArchiveStatus(envID, days, h.Settings.InactiveHours(envID))
	if err != nil {
		apiErrorResponse(w, "error counting stale nodes", http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, status)
}

// AutoArchiveNodes archives the stale nodes of every environment with an
// auto-archive policy and returns how many. An environment that fails is logged
// and tried again on the next sweep. Several osctrl-api may run it at once.
func (h *HandlersApi) AutoArchiveNodes(ctx context.Context) int {
	envs, err := h.Envs.All()
	if err != nil {
		log.Err(err).Msg("error getting environments to auto-archive nodes")
		return 0
	}
	total := 0
	for _, env := range envs {
		days, err := h.Settings.AutoArchiveDays(env.ID)
		if err != nil {
			log.Err(err).Msgf("error reading auto-archive policy of environment %s", env.Name)
			continue
		}
		count, err := h.Nodes.ArchiveStaleNodes(env.ID, days, h.Settings.InactiveHours(env.ID), func(node nodes.OsqueryNode) {
			h.deleteNodeRows(ctx, node.UUID)
			seen := "never seen"
			if !node.LastSeen.IsZero() {
				seen = "last seen " + node.LastSeen.UTC().Format(time.RFC3339)
			}
			h.AuditLog.NodeAction("osctrl-api", fmt.Sprintf("archived node %s (%s), %s, by the %d-day auto-archive policy",
				node.UUID, node.Hostname, seen, days), "", env.ID)
		})
		if err != nil {
			log.Err(err).Msgf("error auto-archiving nodes of environment %s", env.Name)
		}
		if count > 0 {
			log.Info().Msgf("auto-archived %d nodes of environment %s", count, env.Name)
		}
		total += count
	}
	return total
}
