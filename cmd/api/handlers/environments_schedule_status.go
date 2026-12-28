package handlers

import (
	"context"
	"errors"
	"fmt"
	"math"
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
	since, ok := scheduleSince(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), scheduleStatusTimeout)
	defer cancel()
	status, err := logging.ScheduleStatus(h.DB.WithContext(ctx), env, since)
	if err != nil {
		apiErrorResponse(w, "error getting schedule status", http.StatusInternalServerError, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, status)
}

// scheduleSince reads the hours to look back. It writes the error response and
// returns false when they are out of range.
func scheduleSince(w http.ResponseWriter, r *http.Request) (time.Time, bool) {
	hours, ok := queryInt(w, r, "hours", defaultScheduleStatusHours, maxScheduleStatusHours)
	return time.Now().Add(-time.Duration(hours) * time.Hour), ok
}

// queryInt reads a query parameter between 1 and highest. It writes the error
// response and returns false when the value is anything else.
func queryInt(w http.ResponseWriter, r *http.Request, name string, standard, highest int) (int, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return standard, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > highest {
		apiErrorResponse(w, fmt.Sprintf("%s must be between 1 and %d", name, highest), http.StatusBadRequest, err)
		return 0, false
	}
	return n, true
}

// EnvScheduleResultsHandler - GET handler for the results of one scheduled query
// @Summary List scheduled query results
// @Description Returns the results the hosts of an environment sent for one scheduled or pack query, newest first, from the logs in the database. At most the first 20 rows of each result are included; total_rows counts them all.
// @Tags environments
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param query query string true "Name of the query"
// @Param pack query string false "Name of its pack, for a pack query"
// @Param hours query int false "Hours to look back, 1 to 168 (default 24)"
// @Param limit query int false "Results per page, 1 to 100 (default 50)"
// @Param before query int false "The next value of the page before"
// @Success 200 {object} types.ScheduleResults
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Security ApiKeyAuth
// @Router /api/v1/environments/schedule-results/{env} [get]
func (h *HandlersApi) EnvScheduleResultsHandler(w http.ResponseWriter, r *http.Request) {
	env, _, ok := h.managedEnv(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	if q.Get("query") == "" {
		apiErrorResponse(w, "query is required", http.StatusBadRequest, nil)
		return
	}
	since, ok := scheduleSince(w, r)
	if !ok {
		return
	}
	limit, ok := queryInt(w, r, "limit", 50, 100)
	if !ok {
		return
	}
	before, ok := queryInt(w, r, "before", 0, math.MaxInt)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), scheduleStatusTimeout)
	defer cancel()
	page, err := logging.ScheduleResults(h.DB.WithContext(ctx), env, q.Get("pack"), q.Get("query"), since, uint(before), limit)
	if err != nil {
		if errors.Is(err, logging.ErrNotScheduled) {
			apiErrorResponse(w, "scheduled query not found", http.StatusNotFound, err)
		} else {
			apiErrorResponse(w, "error getting schedule results", http.StatusInternalServerError, err)
		}
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, page)
}
