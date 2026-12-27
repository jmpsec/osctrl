package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/handlers"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/posture"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/utils"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// NodeHandler - GET Handler for single JSON nodes
// @Summary Get node
// @Description Returns a single enrolled node in an environment, visible to the caller (per query/carve tier and scope tags); node_key is included only for environment admins.
// @Tags nodes
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param node path string true "Node UUID, hostname, or local name"
// @Success 200 {object} types.NodeView
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/node/{node} [get]
func (h *HandlersApi) NodeHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Extract environment
	envVar := r.PathValue("env")
	if envVar == "" {
		apiErrorResponse(w, "error with environment", http.StatusBadRequest, nil)
		return
	}
	// Get environment
	env, err := h.Envs.Get(envVar)
	if err != nil {
		apiErrorResponse(w, "error getting environment", http.StatusInternalServerError, nil)
		return
	}
	// Get context data and check access
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	scope, err := h.dataScope(r.Context(), ctx[ctxUser], env.UUID)
	if err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return
	}
	if scope.Tier == users.TierNone {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	// Extract host identifier for node
	nodeVar := r.PathValue("node")
	if nodeVar == "" {
		apiErrorResponse(w, "error getting node", http.StatusBadRequest, nil)
		return
	}
	// Get node by identifier, scoped to this environment and the caller's visibility
	node, ok, err := h.visibleNode(scope, env, nodeVar)
	if err != nil {
		apiErrorResponse(w, "error getting node", http.StatusInternalServerError, err)
		return
	}
	if !ok {
		apiErrorResponse(w, "node not found", http.StatusNotFound, nil)
		return
	}
	log.Debug().Msgf("Returned node %s", nodeVar)
	// Project to the SPA-facing view that surfaces parsed-and-sanitized
	// enrichment fields (CPU cores, BIOS, hardware vendor/model) parsed from
	// the otherwise-hidden RawEnrollment blob. The enroll_secret inside that
	// blob is intentionally NOT in the projection — see pkg/types/node_view.go.
	view := h.projectNode(node)
	// node_key authenticates the osquery agent: admins only.
	if h.Users.CheckPermissionsContext(r.Context(), ctx[ctxUser], users.AdminLevel, env.UUID) {
		view.NodeKey = node.NodeKey
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, view)
}

// ActiveNodesHandler - GET Handler for active JSON nodes
// @Summary List active nodes
// @Description Returns active enrolled nodes for an environment.
// @Tags nodes
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Success 200 {array} nodes.OsqueryNode
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/active [get]
func (h *HandlersApi) ActiveNodesHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Extract environment
	envVar := r.PathValue("env")
	if envVar == "" {
		apiErrorResponse(w, "error with environment", http.StatusBadRequest, nil)
		return
	}
	// Get environment
	env, err := h.Envs.Get(envVar)
	if err != nil {
		apiErrorResponse(w, "error getting environment", http.StatusInternalServerError, nil)
		return
	}
	// Get context data and check access
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	scope, err := h.dataScope(r.Context(), ctx[ctxUser], env.UUID)
	if err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return
	}
	if scope.Tier == users.TierNone {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	// Get nodes — scoped to this environment (resolves audit finding U-DB-2)
	hours := h.Settings.InactiveHours(env.ID)
	nodeList, err := h.Nodes.Replica().GetByEnv(env.Name, nodes.ActiveNodes, hours)
	if err != nil {
		apiErrorResponse(w, "error getting nodes", http.StatusInternalServerError, err)
		return
	}
	if scope.Tier != users.TierFull {
		nodeList, err = h.filterNodes(nodeList, scope)
		if err != nil {
			apiErrorResponse(w, "error getting nodes", http.StatusInternalServerError, err)
			return
		}
	}
	if len(nodeList) == 0 {
		apiErrorResponse(w, "no nodes", http.StatusNotFound, nil)
		return
	}
	// Serialize and serve JSON
	log.Debug().Msg("Returned active nodes")
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, nodeList)
}

// InactiveNodesHandler - GET Handler for inactive JSON nodes
// @Summary List inactive nodes
// @Description Returns inactive enrolled nodes for an environment.
// @Tags nodes
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Success 200 {array} nodes.OsqueryNode
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/inactive [get]
func (h *HandlersApi) InactiveNodesHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Extract environment
	envVar := r.PathValue("env")
	if envVar == "" {
		apiErrorResponse(w, "error with environment", http.StatusBadRequest, nil)
		return
	}
	// Get environment
	env, err := h.Envs.Get(envVar)
	if err != nil {
		apiErrorResponse(w, "error getting environment", http.StatusInternalServerError, nil)
		return
	}
	// Get context data and check access
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	scope, err := h.dataScope(r.Context(), ctx[ctxUser], env.UUID)
	if err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return
	}
	if scope.Tier == users.TierNone {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	// Get nodes — scoped to this environment (resolves audit finding U-DB-2)
	hours := h.Settings.InactiveHours(env.ID)
	nodeList, err := h.Nodes.Replica().GetByEnv(env.Name, nodes.InactiveNodes, hours)
	if err != nil {
		apiErrorResponse(w, "error getting nodes", http.StatusInternalServerError, err)
		return
	}
	if scope.Tier != users.TierFull {
		nodeList, err = h.filterNodes(nodeList, scope)
		if err != nil {
			apiErrorResponse(w, "error getting nodes", http.StatusInternalServerError, err)
			return
		}
	}
	if len(nodeList) == 0 {
		apiErrorResponse(w, "no nodes", http.StatusNotFound, nil)
		return
	}
	// Serialize and serve JSON
	log.Debug().Msg("Returned inactive nodes")
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, nodeList)
}

// AllNodesHandler - GET Handler for all JSON nodes
// @Summary List all nodes
// @Description Returns all enrolled nodes for an environment.
// @Tags nodes
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Success 200 {array} nodes.OsqueryNode
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/all [get]
func (h *HandlersApi) AllNodesHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Extract environment
	envVar := r.PathValue("env")
	if envVar == "" {
		apiErrorResponse(w, "error with environment", http.StatusBadRequest, nil)
		return
	}
	// Get environment
	env, err := h.Envs.Get(envVar)
	if err != nil {
		apiErrorResponse(w, "error getting environment", http.StatusBadRequest, nil)
		return
	}
	// Get context data and check access
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	scope, err := h.dataScope(r.Context(), ctx[ctxUser], env.UUID)
	if err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return
	}
	if scope.Tier == users.TierNone {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	// Get nodes — scoped to this environment (resolves audit finding U-DB-2)
	nodeList, err := h.Nodes.Replica().GetByEnv(env.Name, nodes.AllNodes, 0)
	if err != nil {
		apiErrorResponse(w, "error getting nodes", http.StatusInternalServerError, err)
		return
	}
	if scope.Tier != users.TierFull {
		nodeList, err = h.filterNodes(nodeList, scope)
		if err != nil {
			apiErrorResponse(w, "error getting nodes", http.StatusInternalServerError, err)
			return
		}
	}
	if len(nodeList) == 0 {
		apiErrorResponse(w, "no nodes", http.StatusNotFound, nil)
		return
	}
	// Serialize and serve JSON
	log.Debug().Msg("Returned all nodes")
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, nodeList)
}

// DeleteNodeHandler - POST Handler to delete single node
// @Summary Delete node
// @Description Deletes a node from an environment.
// @Tags nodes
// @Accept json
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param request body types.ApiNodeGenericRequest true "Request body"
// @Success 200 {object} types.ApiGenericResponse
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/delete [post]
func (h *HandlersApi) DeleteNodeHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Extract environment
	envVar := r.PathValue("env")
	if envVar == "" {
		apiErrorResponse(w, "error with environment", http.StatusBadRequest, nil)
		return
	}
	// Get environment
	env, err := h.Envs.Get(envVar)
	if err != nil {
		apiErrorResponse(w, "error getting environment", http.StatusInternalServerError, nil)
		return
	}
	// Get context data and check access
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	if !h.Users.CheckPermissionsContext(r.Context(), ctx[ctxUser], users.AdminLevel, env.UUID) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	var n types.ApiNodeGenericRequest
	// Parse request JSON body
	if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
		apiErrorResponse(w, "error parsing POST body", http.StatusInternalServerError, err)
		return
	}
	node, err := h.Nodes.GetByUUIDEnv(n.UUID, env.ID)
	if err != nil {
		apiErrorResponse(w, "node not found", http.StatusNotFound, err)
		return
	}
	if err := h.Nodes.ArchiveDelete(node); errors.Is(err, gorm.ErrRecordNotFound) {
		apiErrorResponse(w, "node not found", http.StatusNotFound, err)
		return
	} else if err != nil {
		apiErrorResponse(w, "error deleting node", http.StatusInternalServerError, err)
		return
	}
	h.deleteNodeRows(context.WithoutCancel(r.Context()), node.UUID)
	log.Debug().Msgf("Deleted node %s", n.UUID)
	h.AuditLog.NodeAction(ctx[ctxUser], "deleted node "+n.UUID, strings.Split(r.RemoteAddr, ":")[0], env.ID)
	// Serialize and serve JSON
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, types.ApiGenericResponse{Message: "node deleted"})
}

// deleteNodeRows removes the per-UUID rows of a deleted node. The node is gone
// either way; a leftover row is logged, not fatal.
func (h *HandlersApi) deleteNodeRows(ctx context.Context, uuid string) {
	// Overrides, extensions and pins are keyed by UUID alone. If the same UUID
	// is still enrolled in another environment they may be that node's, so
	// leave them; the ones that belonged to this node are inert without it.
	if h.Nodes.CheckByUUID(uuid) {
		return
	}
	if err := h.NodeConfig.Delete(ctx, uuid); err != nil {
		log.Err(err).Msgf("error removing config override of deleted node %s", uuid)
	}
	if h.FlagsOverrides != nil {
		if err := errors.Join(h.FlagsOverrides.Delete(ctx, uuid), h.FlagsOverrides.DeleteStatus(uuid)); err != nil {
			log.Err(err).Msgf("error removing flags override of deleted node %s", uuid)
		}
	}
	if h.Extensions != nil {
		if err := h.Extensions.DeleteNode(uuid); err != nil {
			log.Err(err).Msgf("error removing extensions of deleted node %s", uuid)
		}
	}
	if h.OsqueryVersions != nil {
		if err := h.OsqueryVersions.DeleteNodeRecords(uuid); err != nil {
			log.Err(err).Msgf("error removing osquery pin of deleted node %s", uuid)
		}
	}
}

// TagNodeHandler - POST Handler to tag a node
// @Summary Tag node
// @Description Adds or updates a tag on a node.
// @Tags nodes
// @Accept json
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param request body types.ApiNodeTagRequest true "Request body"
// @Success 200 {object} types.ApiGenericResponse
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/tag [post]
func (h *HandlersApi) TagNodeHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Extract environment
	envVar := r.PathValue("env")
	if envVar == "" {
		apiErrorResponse(w, "error with environment", http.StatusBadRequest, nil)
		return
	}
	// Get environment
	env, err := h.Envs.Get(envVar)
	if err != nil {
		apiErrorResponse(w, "error getting environment", http.StatusInternalServerError, nil)
		return
	}
	// Get context data and check access
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	if !h.Users.CheckPermissionsContext(r.Context(), ctx[ctxUser], users.AdminLevel, env.UUID) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	var t types.ApiNodeTagRequest
	// Parse request JSON body
	if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
		apiErrorResponse(w, "error parsing POST body", http.StatusBadRequest, err)
		return
	}
	if t.UUID == "" || t.Tag == "" {
		apiErrorResponse(w, "uuid and tag are required", http.StatusBadRequest, nil)
		return
	}
	// Get node by UUID
	n, err := h.Nodes.GetByUUIDEnv(t.UUID, env.ID)
	if err != nil {
		if err.Error() == "record not found" {
			apiErrorResponse(w, "node not found", http.StatusNotFound, err)
		} else {
			apiErrorResponse(w, "error getting node", http.StatusInternalServerError, err)
		}
		return
	}
	if err := h.Tags.TagNode(t.Tag, n, ctx[ctxUser], false, t.Type, t.Custom); err != nil {
		apiErrorResponse(w, "error tagging node", http.StatusInternalServerError, err)
		return
	}
	if ok, tag := h.Tags.ExistsGet(t.Tag, env.ID); ok && tag.Sensitive {
		if err := h.cancelOutOfScope(context.Background(), []uint{n.ID}); err != nil {
			log.Err(err).Msgf("error canceling out-of-scope pending work for node %d", n.ID)
		}
	}
	log.Debug().Msgf("Tagged node %s with %s", n.UUID, t.Tag)
	h.AuditLog.NodeAction(ctx[ctxUser], "tagged node "+n.UUID+" with "+t.Tag, strings.Split(r.RemoteAddr, ":")[0], env.ID)
	// Serialize and serve JSON
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, types.ApiGenericResponse{Message: "node tagged"})
}

// LookupNodeHandler - POST Handler to lookup a node by identifier
// @Summary Lookup node
// @Description Looks up a node by UUID, hostname, or local name.
// @Tags nodes
// @Accept json
// @Produce json
// @Param request body types.ApiLookupRequest true "Request body"
// @Success 200 {object} nodes.OsqueryNode
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/nodes/lookup [post]
func (h *HandlersApi) LookupNodeHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Get context data and check access
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	if !h.Users.HasRoleContext(r.Context(), ctx[ctxUser], users.RoleReadOnly) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	var l types.ApiLookupRequest
	// Parse request JSON body
	if err := json.NewDecoder(r.Body).Decode(&l); err != nil {
		apiErrorResponse(w, "error parsing POST body", http.StatusInternalServerError, err)
		return
	}
	if l.Identifier == "" {
		apiErrorResponse(w, "error with identifier", http.StatusBadRequest, nil)
		return
	}
	n, err := h.Nodes.GetByIdentifier(l.Identifier)
	if err != nil {
		if err.Error() == "record not found" {
			apiErrorResponse(w, "node not found", http.StatusNotFound, err)
		} else {
			apiErrorResponse(w, "error getting node", http.StatusInternalServerError, err)
		}
		return
	}
	// A node outside the caller's data scope looks like a missing one.
	if env, err := h.Envs.GetByID(n.EnvironmentID); err != nil {
		apiErrorResponse(w, "error getting node", http.StatusInternalServerError, err)
		return
	} else if scope, err := h.dataScope(r.Context(), ctx[ctxUser], env.UUID); err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return
	} else if keep, err := h.filterIDs(scope, []uint{n.ID}); err != nil {
		apiErrorResponse(w, "error getting node", http.StatusInternalServerError, err)
		return
	} else if len(keep) == 0 {
		apiErrorResponse(w, "node not found", http.StatusNotFound, nil)
		return
	}
	log.Debug().Msgf("Looked up node %s", l.Identifier)
	// Serialize and serve JSON
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, n)
}

func (h *HandlersApi) projectNode(node nodes.OsqueryNode) types.NodeView {
	var countryCode string
	if h.GeoIP != nil && node.IPAddress != "" {
		countryCode = h.GeoIP.Lookup(node.IPAddress)
	}
	var uptime *types.NodeUptime
	var postureSummary *types.NodePostureSummary
	if h.PostureEnabled && h.Posture != nil {
		var err error
		uptime, err = h.Posture.Replica().GetUptimeByNode(node.UUID)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			log.Warn().Err(err).Str("node_uuid", node.UUID).Msg("posture: failed to load node uptime")
		}
		postureSummary, err = h.Posture.Replica().GetSummaryByNode(node.UUID)
		if err != nil {
			log.Warn().Err(err).Str("node_uuid", node.UUID).Msg("posture: failed to load node posture summary")
			postureSummary = nil
		}
	}
	var nodeTags []tags.AdminTag
	if h.Tags != nil {
		var err error
		nodeTags, err = h.Tags.GetTags(node)
		if err != nil {
			log.Warn().Err(err).Uint("node_id", node.ID).Str("node_uuid", node.UUID).Msg("tags: failed to load node tags")
			nodeTags = nil
		}
	}
	health := types.CalculateNodeHealth(node, h.inactiveHours(node.EnvironmentID), h.PostureEnabled, postureSummary)
	return types.ProjectNodeWithCountryUptimePostureTagsAndHealth(node, countryCode, uptime, postureSummary, nodeTags, health)
}

func (h *HandlersApi) projectNodesWithGeo(in []nodes.OsqueryNode) []types.NodeView {
	var lookup func(string) string
	if h.GeoIP != nil {
		lookup = h.GeoIP.Lookup
	}
	uptimes := map[string]*types.NodeUptime{}
	postureSummaries := map[string]*types.NodePostureSummary{}
	nodeTags := map[uint][]tags.AdminTag{}
	if h.PostureEnabled && h.Posture != nil && len(in) > 0 {
		uuids := make([]string, 0, len(in))
		for _, node := range in {
			uuids = append(uuids, node.UUID)
		}
		var err error
		uptimes, err = h.Posture.Replica().GetUptimeByNodes(uuids)
		if err != nil {
			log.Warn().Err(err).Msg("posture: failed to load node uptime batch")
			uptimes = map[string]*types.NodeUptime{}
		}
		postureSummaries, err = h.Posture.Replica().GetSummaryByNodes(uuids)
		if err != nil {
			log.Warn().Err(err).Msg("posture: failed to load node posture summary batch")
			postureSummaries = map[string]*types.NodePostureSummary{}
		}
	}
	if h.Tags != nil && len(in) > 0 {
		nodeIDs := make([]uint, 0, len(in))
		for _, node := range in {
			nodeIDs = append(nodeIDs, node.ID)
		}
		var err error
		nodeTags, err = h.Tags.GetTagsByNodeIDs(nodeIDs)
		if err != nil {
			log.Warn().Err(err).Msg("tags: failed to load node tags batch")
			nodeTags = map[uint][]tags.AdminTag{}
		}
	}
	healthByNode := make(map[uint]types.NodeHealth, len(in))
	hoursByEnv := make(map[uint]int64)
	for _, node := range in {
		inactiveHours, ok := hoursByEnv[node.EnvironmentID]
		if !ok {
			inactiveHours = h.inactiveHours(node.EnvironmentID)
			hoursByEnv[node.EnvironmentID] = inactiveHours
		}
		posture := postureSummaries[node.UUID]
		if posture == nil {
			posture = postureSummaries[strings.ToUpper(node.UUID)]
		}
		healthByNode[node.ID] = types.CalculateNodeHealth(node, inactiveHours, h.PostureEnabled, posture)
	}
	return types.ProjectNodesWithCountryUptimePostureTagsAndHealth(in, lookup, uptimes, postureSummaries, nodeTags, healthByNode)
}

func (h *HandlersApi) inactiveHours(envID uint) int64 {
	if h.Settings == nil {
		return settings.DefaultInactiveHours
	}
	return h.Settings.InactiveHours(envID)
}

// NodesPagedHandler returns paginated, sorted, searchable nodes for an env.
// This is the canonical endpoint consumed by the React admin SPA.
//
// Query params:
//
//	status:    "all" | "active" | "inactive" (default "all")
//	q:         free-text search (case-insensitive partial match on uuid,
//	           hostname, localname, ip, username, osquery_user, platform, version)
//	sort:      one of nodes.SortableColumns keys (default "lastseen")
//	dir:       "asc" | "desc" (default "desc" for lastseen, "asc" otherwise)
//	page:      1-indexed page number (default 1)
//	page_size: 1..500 (default 50)
//
// @Summary List paginated nodes
// @Description Returns paginated, filtered, and sorted nodes for an environment.
// @Tags nodes
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param page query int false "Page number"
// @Param page_size query int false "Page size"
// @Param q query string false "Search query"
// @Param status query string false "Node status filter"
// @Param platform query string false "Platform filter"
// @Param sort query string false "Sort field"
// @Param order query string false "Sort order"
// @Param drifted query bool false "Only nodes drifted from a baseline (true); requires --baseline-enabled"
// @Success 200 {object} types.NodesPagedResponse
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env} [get]
func (h *HandlersApi) NodesPagedHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// env from URL path
	envVar := r.PathValue("env")
	env, err := h.Envs.Get(envVar)
	if err != nil {
		// try by name for callers that pass an env name (legacy compat)
		envByName, err2 := h.Envs.GetByName(envVar)
		if err2 != nil {
			apiErrorResponse(w, "environment not found", http.StatusNotFound, err)
			return
		}
		env = envByName
	}

	// auth context — user
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	scope, err := h.visibleScope(r.Context(), ctx[ctxUser], env.UUID)
	if err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return
	}
	if scope.Tier == users.TierNone {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}

	// params
	q := r.URL.Query()
	status := q.Get("status")
	if status == "" {
		status = "all"
	}
	switch status {
	case "all", "active", "inactive":
	default:
		apiErrorResponse(w, "invalid status (all|active|inactive)", http.StatusBadRequest, nil)
		return
	}
	search := q.Get("q")
	dirParam := strings.ToLower(q.Get("dir"))
	sortCol := q.Get("sort")
	var desc bool
	switch dirParam {
	case "asc":
		desc = false
	case "desc":
		desc = true
	default:
		// No explicit direction: default to desc for time-based columns,
		// asc for everything else. Matches OpenAPI default of "desc" for
		// the most common SPA sort (lastseen).
		switch sortCol {
		case "", "lastseen", "firstseen":
			desc = true
		default:
			desc = false
		}
	}
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))

	// Platform bucket filter — empty string disables. Validated inside
	// applyPlatformBucket: unknown buckets become no-ops. We do still allow
	// the explicit value "other" so the SPA can offer an "Other" chip for
	// platforms that don't fit linux/darwin/windows.
	platformBucket := strings.ToLower(strings.TrimSpace(q.Get("platform")))
	switch platformBucket {
	case "", "linux", "darwin", "windows", "other":
		// allowed
	default:
		apiErrorResponse(w, "invalid platform (linux|darwin|windows|other)", http.StatusBadRequest, nil)
		return
	}

	// drifted=true narrows to nodes drifted from a baseline. Drift details
	// are node data, so the caller also needs a data tier, and the list is
	// limited to their data scope as well as their list scope.
	filter := scope.Apply
	if q.Has("drifted") {
		if h.Baselines == nil {
			apiErrorResponse(w, "baselines are not enabled", http.StatusBadRequest, nil)
			return
		}
		if q.Get("drifted") != "true" {
			apiErrorResponse(w, "invalid drifted (true)", http.StatusBadRequest, nil)
			return
		}
		data, err := h.dataScope(r.Context(), ctx[ctxUser], env.UUID)
		if err != nil {
			apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
			return
		}
		if data.Tier == users.TierNone {
			apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
			return
		}
		drifted, err := h.Baselines.DriftedFilter(env.ID)
		if err != nil {
			apiErrorResponse(w, "failed to query nodes", http.StatusInternalServerError, err)
			return
		}
		filter = func(db *gorm.DB) *gorm.DB { return drifted(data.Apply(scope.Apply(db))) }
	}

	hours := h.Settings.InactiveHours(env.ID)
	pageData, err := h.Nodes.Replica().GetByEnvPaged(env.Name, status, hours, search, page, pageSize, sortCol, desc, platformBucket, filter)
	if err != nil {
		apiErrorResponse(w, "failed to query nodes", http.StatusInternalServerError, err)
		return
	}

	// Normalize page/pageSize back so the client sees what was actually applied.
	if pageSize <= 0 {
		pageSize = 50
	} else if pageSize > 500 {
		pageSize = 500
	}
	if page <= 0 {
		page = 1
	}
	totalPages := int((pageData.TotalItems + int64(pageSize) - 1) / int64(pageSize))
	if totalPages == 0 {
		totalPages = 1
	}

	log.Debug().Msgf("Returned paged nodes for env %s page %d", env.Name, page)
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, types.NodesPagedResponse{
		// ProjectNodes adds the parsed `system_info` enrichment block per row.
		// The enroll_secret inside RawEnrollment is intentionally excluded.
		Items:      h.projectNodesWithGeo(pageData.Items),
		Page:       page,
		PageSize:   pageSize,
		TotalItems: pageData.TotalItems,
		TotalPages: totalPages,
	})
}

// PostureProfilesHandler — GET /api/v1/posture/profiles
//
// Returns all predefined posture check profiles that operators can merge
// into an environment's schedule config.
// @Summary List posture profiles
// @Description Returns predefined posture check profiles for different node types.
// @Tags posture
// @Produce json
// @Success 200 {array} posture.PostureProfile
// @Security ApiKeyAuth
// @Router /api/v1/posture/profiles [get]
func (h *HandlersApi) PostureProfilesHandler(w http.ResponseWriter, r *http.Request) {
	ctxVal := r.Context().Value(ContextKey(contextAPI))
	if ctxVal == nil {
		apiErrorResponse(w, "missing auth context", http.StatusUnauthorized, nil)
		return
	}
	if h.Posture == nil {
		apiErrorResponse(w, "posture not configured", http.StatusServiceUnavailable, nil)
		return
	}
	profiles, err := h.Posture.AllProfiles()
	if err != nil {
		apiErrorResponse(w, "error getting posture profiles", http.StatusInternalServerError, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, profiles)
}

// PostureProfileHandler — GET /api/v1/posture/profiles/{id}
//
// Returns a single posture profile by ID.
// @Summary Get posture profile
// @Description Returns a single posture check profile by ID.
// @Tags posture
// @Produce json
// @Param id path string true "Profile ID"
// @Success 200 {object} posture.PostureProfile
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Security ApiKeyAuth
// @Router /api/v1/posture/profiles/{id} [get]
func (h *HandlersApi) PostureProfileHandler(w http.ResponseWriter, r *http.Request) {
	ctxVal := r.Context().Value(ContextKey(contextAPI))
	if ctxVal == nil {
		apiErrorResponse(w, "missing auth context", http.StatusUnauthorized, nil)
		return
	}
	profileID := r.PathValue("id")
	if profileID == "" {
		apiErrorResponse(w, "profile id required", http.StatusBadRequest, nil)
		return
	}
	if h.Posture == nil {
		apiErrorResponse(w, "posture not configured", http.StatusServiceUnavailable, nil)
		return
	}
	profile, err := h.Posture.GetProfile(profileID)
	if err != nil {
		apiErrorResponse(w, "profile not found", http.StatusNotFound, nil)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, profile)
}

// NodePostureHandler — GET /api/v1/nodes/{env}/node/{uuid}/posture
//
// Returns all posture categories for a node (latest snapshot per category).
// @Summary Get node posture
// @Description Returns security and compliance posture data for a node.
// @Tags nodes
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param uuid path string true "Node UUID"
// @Success 200 {array} posture.NodePosture
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/node/{uuid}/posture [get]
func (h *HandlersApi) NodePostureHandler(w http.ResponseWriter, r *http.Request) {
	ctxVal := r.Context().Value(ContextKey(contextAPI))
	if ctxVal == nil {
		apiErrorResponse(w, "missing auth context", http.StatusUnauthorized, nil)
		return
	}
	ctx := ctxVal.(ContextValue)
	user := ctx[ctxUser]

	envVar := r.PathValue("env")
	uuidVar := r.PathValue("uuid")
	if envVar == "" || uuidVar == "" {
		apiErrorResponse(w, "env and uuid required", http.StatusBadRequest, nil)
		return
	}
	env, err := h.Envs.Get(envVar)
	if err != nil {
		apiErrorResponse(w, "error getting environment", http.StatusNotFound, err)
		return
	}
	scope, err := h.dataScope(r.Context(), user, env.UUID)
	if err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return
	}
	if scope.Tier == users.TierNone {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt by %s", user))
		return
	}
	node, ok, err := h.visibleNode(scope, env, uuidVar)
	if err != nil {
		apiErrorResponse(w, "error getting node", http.StatusInternalServerError, err)
		return
	}
	if !ok {
		apiErrorResponse(w, "node not found", http.StatusNotFound, nil)
		return
	}
	if h.Posture == nil {
		apiErrorResponse(w, "posture not configured", http.StatusServiceUnavailable, nil)
		return
	}
	records, err := h.Posture.Replica().GetByNode(node.UUID)
	if err != nil {
		apiErrorResponse(w, "error getting posture", http.StatusInternalServerError, err)
		return
	}
	if records == nil {
		records = []posture.NodePosture{}
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, records)
}

// NodePostureScoreHandler — GET /api/v1/nodes/{env}/node/{uuid}/posture/score
//
// Evaluates the node's posture data against SOC2/ISO 27001 controls
// and returns a quantified risk score.
// @Summary Get node posture risk score
// @Description Returns a security and compliance risk score based on posture data.
// @Tags nodes
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param uuid path string true "Node UUID"
// @Success 200 {object} posture.PostureScore
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/node/{uuid}/posture/score [get]
func (h *HandlersApi) NodePostureScoreHandler(w http.ResponseWriter, r *http.Request) {
	ctxVal := r.Context().Value(ContextKey(contextAPI))
	if ctxVal == nil {
		apiErrorResponse(w, "missing auth context", http.StatusUnauthorized, nil)
		return
	}
	ctx := ctxVal.(ContextValue)
	user := ctx[ctxUser]

	envVar := r.PathValue("env")
	uuidVar := r.PathValue("uuid")
	if envVar == "" || uuidVar == "" {
		apiErrorResponse(w, "env and uuid required", http.StatusBadRequest, nil)
		return
	}
	env, err := h.Envs.Get(envVar)
	if err != nil {
		apiErrorResponse(w, "error getting environment", http.StatusNotFound, err)
		return
	}
	scope, err := h.dataScope(r.Context(), user, env.UUID)
	if err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return
	}
	if scope.Tier == users.TierNone {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt by %s", user))
		return
	}
	node, ok, err := h.visibleNode(scope, env, uuidVar)
	if err != nil {
		apiErrorResponse(w, "error getting node", http.StatusInternalServerError, err)
		return
	}
	if !ok {
		apiErrorResponse(w, "node not found", http.StatusNotFound, nil)
		return
	}
	if h.Posture == nil {
		apiErrorResponse(w, "posture not configured", http.StatusServiceUnavailable, nil)
		return
	}
	score, err := h.Posture.ScoreNode(node.UUID)
	if err != nil {
		apiErrorResponse(w, "error scoring posture", http.StatusInternalServerError, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, score)
}

// visibleNode finds a node in env by identifier; ok is false when it is
// missing or outside scope (both look the same to callers).
func (h *HandlersApi) visibleNode(scope handlers.NodeScope, env environments.TLSEnvironment, identifier string) (nodes.OsqueryNode, bool, error) {
	node, err := h.Nodes.GetByIdentifierEnv(identifier, env.ID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nodes.OsqueryNode{}, false, nil
	}
	if err != nil {
		return nodes.OsqueryNode{}, false, err
	}
	if scope.Tier != users.TierFull {
		if ids, err := h.filterIDs(scope, []uint{node.ID}); err != nil || len(ids) == 0 {
			return nodes.OsqueryNode{}, false, err
		}
	}
	return node, true, nil
}

func (h *HandlersApi) filterIDs(scope handlers.NodeScope, ids []uint) ([]uint, error) {
	return scope.FilterIDs(h.DB, ids)
}

// filterNodes keeps the nodes inside scope, preserving order.
func (h *HandlersApi) filterNodes(in []nodes.OsqueryNode, scope handlers.NodeScope) ([]nodes.OsqueryNode, error) {
	ids := make([]uint, len(in))
	for i, n := range in {
		ids[i] = n.ID
	}
	keep, err := h.filterIDs(scope, ids)
	if err != nil {
		return nil, err
	}
	ok := make(map[uint]bool, len(keep))
	for _, id := range keep {
		ok[id] = true
	}
	out := []nodes.OsqueryNode{}
	for _, n := range in {
		if ok[n.ID] {
			out = append(out, n)
		}
	}
	return out, nil
}
