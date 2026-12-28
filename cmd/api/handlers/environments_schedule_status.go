package handlers

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/utils"
)

const (
	defaultScheduleStatusHours = 24
	maxScheduleStatusHours     = 24 * 7
	// scheduleStatusTimeout stops a read of the logs of a very large fleet.
	scheduleStatusTimeout = 30 * time.Second
)

// EnvScheduleStatusHandler - GET handler for how the scheduled queries of an environment are doing
// @Summary Get environment schedule status
// @Description Returns, for each scheduled and pack query, how many hosts can run it, how many sent results, and how many logged an error running it, over the last hours. It reads the logs in the database: has_logs is false when it holds none for the environment, as when logs go to another destination.
// @Tags environments
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param hours query int false "Hours to look back, 1 to 168 (default 24)"
// @Success 200 {object} types.ScheduleStatus
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Security ApiKeyAuth
// @Router /api/v1/environments/schedule-status/{env} [get]
func (h *HandlersApi) EnvScheduleStatusHandler(w http.ResponseWriter, r *http.Request) {
	env, _, ok := h.managedEnv(w, r)
	if !ok {
		return
	}
	hours := defaultScheduleStatusHours
	if v := r.URL.Query().Get("hours"); v != "" {
		var err error
		if hours, err = strconv.Atoi(v); err != nil || hours < 1 || hours > maxScheduleStatusHours {
			apiErrorResponse(w, "hours must be between 1 and 168", http.StatusBadRequest, err)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), scheduleStatusTimeout)
	defer cancel()
	status, err := logging.ScheduleStatus(h.DB.WithContext(ctx), env, time.Now().Add(-time.Duration(hours)*time.Hour))
	if err != nil {
		apiErrorResponse(w, "error getting schedule status", http.StatusInternalServerError, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, status)
}
