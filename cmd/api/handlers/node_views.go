package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/utils"
	"gorm.io/gorm"
)

const nodeViewMaxBody = 8 << 10

// NodeViewRequest saves a view of the node list.
type NodeViewRequest struct {
	Name string `json:"name" binding:"required" maxLength:"100"`
	// Shared shows the view to everyone who can list the nodes of the
	// environment. It takes environment admin access.
	Shared  bool              `json:"shared"`
	Filters nodes.ViewFilters `json:"filters"`
}

// nodeViewsEnvironment returns the environment and user of a request from
// someone who can list nodes there. It writes the error response otherwise.
func (h *HandlersApi) nodeViewsEnvironment(w http.ResponseWriter, r *http.Request) (env environments.TLSEnvironment, user string, ok bool) {
	env, err := h.Envs.Get(r.PathValue("env"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			apiErrorResponse(w, "environment not found", http.StatusNotFound, err)
		} else {
			apiErrorResponse(w, "error getting environment", http.StatusInternalServerError, err)
		}
		return env, "", false
	}
	user = r.Context().Value(ContextKey(contextAPI)).(ContextValue)[ctxUser]
	scope, err := h.visibleScope(r.Context(), user, env.UUID)
	if err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return env, user, false
	}
	if scope.Tier == users.TierNone {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", user))
		return env, user, false
	}
	return env, user, true
}

// canShareViews says whether a user may change the shared views of an
// environment, and writes the error response if not.
func (h *HandlersApi) canShareViews(w http.ResponseWriter, r *http.Request, user, envUUID string) bool {
	if h.Users.CheckPermissionsContext(r.Context(), user, users.AdminLevel, envUUID) {
		return true
	}
	apiErrorResponse(w, "shared views need environment admin access", http.StatusForbidden, fmt.Errorf("attempt to change a shared view by user %s", user))
	return false
}

// NodeViewsHandler lists the node views a user sees in an environment.
// @Summary List node views
// @Description Returns the shared node views of an environment and the caller's own. A view is a named set of filters for the node list; it holds no nodes.
// @Tags nodes
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Success 200 {array} nodes.NodeView
// @Failure 401 {object} types.ApiErrorResponse
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 404 {object} types.ApiErrorResponse
// @Failure 500 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/views [get]
func (h *HandlersApi) NodeViewsHandler(w http.ResponseWriter, r *http.Request) {
	env, user, ok := h.nodeViewsEnvironment(w, r)
	if !ok {
		return
	}
	views, err := h.Nodes.Views(env.ID, user)
	if err != nil {
		apiErrorResponse(w, "error getting views", http.StatusInternalServerError, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, views)
}

// NodeViewSaveHandler creates or replaces a node view.
// @Summary Save node view
// @Description Creates a node view, or replaces the one with the same name among the shared views or the caller's own. Shared views need environment admin access.
// @Tags nodes
// @Accept json
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param request body NodeViewRequest true "The view"
// @Success 200 {object} nodes.NodeView
// @Failure 400 {object} types.ApiErrorResponse
// @Failure 401 {object} types.ApiErrorResponse
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 404 {object} types.ApiErrorResponse
// @Failure 500 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/views [put]
func (h *HandlersApi) NodeViewSaveHandler(w http.ResponseWriter, r *http.Request) {
	env, user, ok := h.nodeViewsEnvironment(w, r)
	if !ok {
		return
	}
	var body NodeViewRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, nodeViewMaxBody))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&body)
	if err == nil && decoder.Decode(new(any)) != io.EOF {
		err = errors.New("more than one JSON value")
	}
	if err != nil {
		apiErrorResponse(w, "error parsing the view", http.StatusBadRequest, err)
		return
	}
	if body.Shared && !h.canShareViews(w, r, user, env.UUID) {
		return
	}
	view, err := h.Nodes.SaveView(env.ID, user, body.Name, body.Shared, body.Filters)
	if errors.Is(err, nodes.ErrInvalidView) {
		apiErrorResponse(w, err.Error(), http.StatusBadRequest, err)
		return
	}
	if err != nil {
		apiErrorResponse(w, "error saving the view", http.StatusInternalServerError, err)
		return
	}
	if view.Shared {
		h.AuditLog.NodeAction(user, "saved shared node view "+view.Name, utils.GetIP(r), env.ID)
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, view)
}

// NodeViewDeleteHandler deletes a node view.
// @Summary Delete node view
// @Description Deletes one of the caller's own node views, or a shared one with environment admin access.
// @Tags nodes
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param id path int true "View ID"
// @Success 200 {object} types.ApiGenericResponse
// @Failure 400 {object} types.ApiErrorResponse
// @Failure 401 {object} types.ApiErrorResponse
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 404 {object} types.ApiErrorResponse
// @Failure 500 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/views/{id} [delete]
func (h *HandlersApi) NodeViewDeleteHandler(w http.ResponseWriter, r *http.Request) {
	env, user, ok := h.nodeViewsEnvironment(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if err != nil {
		apiErrorResponse(w, "invalid view ID", http.StatusBadRequest, err)
		return
	}
	view, err := h.Nodes.View(env.ID, uint(id), user)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		apiErrorResponse(w, "view not found", http.StatusNotFound, err)
		return
	}
	if err != nil {
		apiErrorResponse(w, "error getting the view", http.StatusInternalServerError, err)
		return
	}
	if view.Shared && !h.canShareViews(w, r, user, env.UUID) {
		return
	}
	if err := h.Nodes.DeleteView(view.ID); err != nil {
		apiErrorResponse(w, "error deleting the view", http.StatusInternalServerError, err)
		return
	}
	if view.Shared {
		h.AuditLog.NodeAction(user, "deleted shared node view "+view.Name, utils.GetIP(r), env.ID)
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, types.ApiGenericResponse{Message: "view deleted"})
}
