package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/jmpsec/osctrl/pkg/baselines"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/handlers"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/utils"
)

// baselineMaxBody bounds a baseline create or update body.
const baselineMaxBody = 64 << 10

// baselineEnv resolves {env} for the authenticated user. Reads need a data
// tier above none and return the caller's node scope; writes need env admin.
// It writes the error response itself.
func (h *HandlersApi) baselineEnv(w http.ResponseWriter, r *http.Request, write bool) (string, environments.TLSEnvironment, handlers.NodeScope, bool) {
	var scope handlers.NodeScope
	ctxVal := r.Context().Value(ContextKey(contextAPI))
	if ctxVal == nil {
		apiErrorResponse(w, "missing auth context", http.StatusUnauthorized, nil)
		return "", environments.TLSEnvironment{}, scope, false
	}
	if h.Baselines == nil {
		apiErrorResponse(w, "baseline drift detection not enabled", http.StatusServiceUnavailable, nil)
		return "", environments.TLSEnvironment{}, scope, false
	}
	user := ctxVal.(ContextValue)[ctxUser]
	env, err := h.Envs.Get(r.PathValue("env"))
	if err != nil {
		apiErrorResponse(w, "environment not found", http.StatusNotFound, err)
		return "", env, scope, false
	}
	if write {
		if !h.Users.CheckPermissionsContext(r.Context(), user, users.AdminLevel, env.UUID) {
			apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt by %s", user))
			return "", env, scope, false
		}
		return user, env, handlers.NodeScope{Tier: users.TierFull}, true
	}
	scope, err = h.dataScope(r.Context(), user, env.UUID)
	if err != nil {
		apiErrorResponse(w, "error reading access", http.StatusInternalServerError, err)
		return "", env, scope, false
	}
	if scope.Tier == users.TierNone {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt by %s", user))
		return "", env, scope, false
	}
	return user, env, scope, true
}

// baselineByID loads {id} of env; a malformed or foreign id is 404.
func (h *HandlersApi) baselineByID(w http.ResponseWriter, r *http.Request, env environments.TLSEnvironment) (baselines.Baseline, bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if err != nil {
		apiErrorResponse(w, "baseline not found", http.StatusNotFound, err)
		return baselines.Baseline{}, false
	}
	b, err := h.Baselines.Get(env.ID, uint(id))
	if err != nil {
		baselineError(w, err)
		return b, false
	}
	return b, true
}

// baselineError maps manager errors to status codes.
func baselineError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, baselines.ErrInvalid):
		apiErrorResponse(w, err.Error(), http.StatusBadRequest, err)
	case errors.Is(err, baselines.ErrExists):
		apiErrorResponse(w, err.Error(), http.StatusConflict, err)
	case errors.Is(err, baselines.ErrNotFound):
		apiErrorResponse(w, "baseline not found", http.StatusNotFound, err)
	default:
		apiErrorResponse(w, "error processing baseline", http.StatusInternalServerError, err)
	}
}

// baselineCollection says whether env's schedule collects category; a
// schedule that does not parse collects nothing.
func (h *HandlersApi) baselineCollection(env environments.TLSEnvironment, category string) string {
	schedule, err := h.Envs.GenStructSchedule([]byte(env.Schedule))
	if err != nil {
		return baselines.CollectionMissing
	}
	return baselines.Collection(schedule, category)
}

func (h *HandlersApi) baselineView(env environments.TLSEnvironment, b baselines.Baseline, scope handlers.NodeScope) (baselines.View, error) {
	counts, err := h.Baselines.Counts(b, scope.Apply)
	if err != nil {
		return baselines.View{}, err
	}
	return baselines.NewView(b, h.baselineCollection(env, b.Category), counts), nil
}

// baselineRequest decodes a create or update body, writing 400 or 413 itself.
// A schedule running the query without snapshot is refused: differential
// results are never evaluated, so the baseline would stay unknown forever.
func (h *HandlersApi) baselineRequest(w http.ResponseWriter, r *http.Request, env environments.TLSEnvironment) (baselines.Input, bool) {
	var req baselines.Request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, baselineMaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			apiErrorResponse(w, "request too large", http.StatusRequestEntityTooLarge, err)
		} else {
			apiErrorResponse(w, "invalid request body", http.StatusBadRequest, err)
		}
		return baselines.Input{}, false
	}
	if h.baselineCollection(env, req.Category) == baselines.CollectionNotSnapshot {
		apiErrorResponse(w, fmt.Sprintf("query %s%s is scheduled without snapshot", baselines.QueryPrefix, req.Category), http.StatusBadRequest, nil)
		return baselines.Input{}, false
	}
	return req.Input(), true
}

// BaselinesListHandler - GET /api/v1/baselines/{env}
// @Summary List baselines of an environment
// @Description Each baseline with whether the schedule collects its query and its node counts within the caller's scope. Requires --baseline-enabled.
// @Tags baselines
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Success 200 {array} baselines.View
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 404 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/baselines/{env} [get]
func (h *HandlersApi) BaselinesListHandler(w http.ResponseWriter, r *http.Request) {
	_, env, scope, ok := h.baselineEnv(w, r, false)
	if !ok {
		return
	}
	list, err := h.Baselines.List(env.ID)
	if err != nil {
		baselineError(w, err)
		return
	}
	out := make([]baselines.View, 0, len(list))
	for _, b := range list {
		v, err := h.baselineView(env, b, scope)
		if err != nil {
			baselineError(w, err)
			return
		}
		out = append(out, v)
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, out)
}

// BaselinesCreateHandler - POST /api/v1/baselines/{env}
// @Summary Create a baseline
// @Description Declares expected values for the results of the scheduled query osctrl:baseline:<category>. A trailing * in a value matches by prefix. Requires environment admin.
// @Tags baselines
// @Accept json
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param body body baselines.Request true "Baseline"
// @Success 201 {object} baselines.View
// @Failure 400 {object} types.ApiErrorResponse
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 409 {object} types.ApiErrorResponse
// @Failure 413 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/baselines/{env} [post]
func (h *HandlersApi) BaselinesCreateHandler(w http.ResponseWriter, r *http.Request) {
	user, env, scope, ok := h.baselineEnv(w, r, true)
	if !ok {
		return
	}
	in, ok := h.baselineRequest(w, r, env)
	if !ok {
		return
	}
	b, err := h.Baselines.Create(env.ID, in, user)
	if err != nil {
		baselineError(w, err)
		return
	}
	h.AuditLog.EnvAction(user, fmt.Sprintf("baseline: create %d %s", b.ID, b.Name), utils.GetIP(r), env.ID)
	v, err := h.baselineView(env, b, scope)
	if err != nil {
		baselineError(w, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusCreated, v)
}

// BaselineGetHandler - GET /api/v1/baselines/{env}/{id}
// @Summary Get a baseline
// @Tags baselines
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param id path int true "Baseline id"
// @Success 200 {object} baselines.View
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 404 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/baselines/{env}/{id} [get]
func (h *HandlersApi) BaselineGetHandler(w http.ResponseWriter, r *http.Request) {
	_, env, scope, ok := h.baselineEnv(w, r, false)
	if !ok {
		return
	}
	b, ok := h.baselineByID(w, r, env)
	if !ok {
		return
	}
	v, err := h.baselineView(env, b, scope)
	if err != nil {
		baselineError(w, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, v)
}

// BaselineUpdateHandler - PATCH /api/v1/baselines/{env}/{id}
// @Summary Update a baseline
// @Description Replaces every field of the baseline; an omitted enabled keeps its value. Nodes read unknown until the next sweep re-evaluates them. Requires environment admin.
// @Tags baselines
// @Accept json
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param id path int true "Baseline id"
// @Param body body baselines.Request true "Baseline"
// @Success 200 {object} baselines.View
// @Failure 400 {object} types.ApiErrorResponse
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 404 {object} types.ApiErrorResponse
// @Failure 409 {object} types.ApiErrorResponse
// @Failure 413 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/baselines/{env}/{id} [patch]
func (h *HandlersApi) BaselineUpdateHandler(w http.ResponseWriter, r *http.Request) {
	user, env, scope, ok := h.baselineEnv(w, r, true)
	if !ok {
		return
	}
	current, ok := h.baselineByID(w, r, env)
	if !ok {
		return
	}
	in, ok := h.baselineRequest(w, r, env)
	if !ok {
		return
	}
	b, err := h.Baselines.Update(env.ID, current.ID, in)
	if err != nil {
		baselineError(w, err)
		return
	}
	h.AuditLog.EnvAction(user, fmt.Sprintf("baseline: update %d %s", b.ID, b.Name), utils.GetIP(r), env.ID)
	v, err := h.baselineView(env, b, scope)
	if err != nil {
		baselineError(w, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, v)
}

// BaselineDeleteHandler - DELETE /api/v1/baselines/{env}/{id}
// @Summary Delete a baseline
// @Description Requires environment admin.
// @Tags baselines
// @Param env path string true "Environment name or UUID"
// @Param id path int true "Baseline id"
// @Success 204
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 404 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/baselines/{env}/{id} [delete]
func (h *HandlersApi) BaselineDeleteHandler(w http.ResponseWriter, r *http.Request) {
	user, env, _, ok := h.baselineEnv(w, r, true)
	if !ok {
		return
	}
	b, ok := h.baselineByID(w, r, env)
	if !ok {
		return
	}
	if err := h.Baselines.Delete(env.ID, b.ID); err != nil {
		baselineError(w, err)
		return
	}
	h.AuditLog.EnvAction(user, fmt.Sprintf("baseline: delete %d %s", b.ID, b.Name), utils.GetIP(r), env.ID)
	w.WriteHeader(http.StatusNoContent)
}

// BaselineNodesHandler - GET /api/v1/baselines/{env}/{id}/nodes
// @Summary Nodes of a baseline with their status
// @Description The nodes the baseline applies to within the caller's scope, by hostname. Status is unknown when a node has no usable data.
// @Tags baselines
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param id path int true "Baseline id"
// @Param status query string false "baseline|drifted|unknown"
// @Param page query int false "Page (1-based)"
// @Param page_size query int false "Page size (default 50, max 500)"
// @Success 200 {object} baselines.NodesResponse
// @Failure 400 {object} types.ApiErrorResponse
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 404 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/baselines/{env}/{id}/nodes [get]
func (h *HandlersApi) BaselineNodesHandler(w http.ResponseWriter, r *http.Request) {
	_, env, scope, ok := h.baselineEnv(w, r, false)
	if !ok {
		return
	}
	b, ok := h.baselineByID(w, r, env)
	if !ok {
		return
	}
	q := r.URL.Query()
	status := q.Get("status")
	switch status {
	case "", baselines.StatusBaseline, baselines.StatusDrifted, baselines.StatusUnknown:
	default:
		apiErrorResponse(w, "status must be baseline, drifted or unknown", http.StatusBadRequest, nil)
		return
	}
	page, _ := strconv.Atoi(q.Get("page"))
	page = max(page, 1)
	size, _ := strconv.Atoi(q.Get("page_size"))
	if size <= 0 {
		size = 50
	}
	size = min(size, 500)
	items, total, err := h.Baselines.Nodes(b, scope.Apply, status, page, size)
	if err != nil {
		baselineError(w, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, baselines.NodesResponse{
		Items: items, Page: page, PageSize: size, TotalItems: total, TotalPages: int((total + int64(size) - 1) / int64(size)),
	})
}

// baselineNode resolves {env} and {uuid} for a node read: a data tier above
// none (403) and the node visible in that scope (404). It writes the error
// response itself.
func (h *HandlersApi) baselineNode(w http.ResponseWriter, r *http.Request) (nodes.OsqueryNode, bool) {
	_, env, scope, ok := h.baselineEnv(w, r, false)
	if !ok {
		return nodes.OsqueryNode{}, false
	}
	node, ok, err := h.visibleNode(scope, env, r.PathValue("uuid"))
	if err != nil {
		apiErrorResponse(w, "error getting node", http.StatusInternalServerError, err)
		return node, false
	}
	if !ok {
		apiErrorResponse(w, "node not found", http.StatusNotFound, nil)
	}
	return node, ok
}

// NodeDriftHandler - GET /api/v1/nodes/{env}/node/{uuid}/drift
// @Summary Baseline status of one node
// @Description Evaluated live against the node's latest data, so a scheduler can hold a node back until it matches. status is drifted when any baseline drifted, else unknown when any is unknown, else baseline; none when no enabled baseline applies.
// @Tags baselines
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param uuid path string true "Node UUID"
// @Success 200 {object} baselines.DriftResponse
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 404 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/node/{uuid}/drift [get]
func (h *HandlersApi) NodeDriftHandler(w http.ResponseWriter, r *http.Request) {
	node, ok := h.baselineNode(w, r)
	if !ok {
		return
	}
	overall, per, err := h.Baselines.NodeDrift(node)
	if err != nil {
		baselineError(w, err)
		return
	}
	if per == nil {
		per = []baselines.NodeStatus{}
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, baselines.DriftResponse{Status: overall, Baselines: per})
}

// NodeBaselineEvidenceHandler - GET /api/v1/nodes/{env}/node/{uuid}/baseline-evidence/{category}
// @Summary Latest baseline query result of one node
// @Tags baselines
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param uuid path string true "Node UUID"
// @Param category path string true "Baseline category"
// @Success 200 {object} baselines.EvidenceResponse
// @Failure 400 {object} types.ApiErrorResponse
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 404 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/node/{uuid}/baseline-evidence/{category} [get]
func (h *HandlersApi) NodeBaselineEvidenceHandler(w http.ResponseWriter, r *http.Request) {
	node, ok := h.baselineNode(w, r)
	if !ok {
		return
	}
	category := r.PathValue("category")
	if !baselines.ValidCategory(category) {
		apiErrorResponse(w, "invalid category", http.StatusBadRequest, nil)
		return
	}
	ev, err := h.Baselines.Evidence(node.ID, node.EnvironmentID, category)
	if errors.Is(err, baselines.ErrNotFound) {
		apiErrorResponse(w, "no data for this category", http.StatusNotFound, nil)
		return
	}
	if err != nil {
		baselineError(w, err)
		return
	}
	resp := baselines.EvidenceResponse{Category: ev.Category, CollectedAt: ev.CollectedAt, ReceivedAt: ev.ReceivedAt, Oversized: ev.Oversized}
	if ev.Rows != "" {
		resp.Rows = json.RawMessage(ev.Rows)
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, resp)
}
