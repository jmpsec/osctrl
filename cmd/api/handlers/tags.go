package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/utils"
	"github.com/rs/zerolog/log"
)

// AllTagsHandler - GET Handler for all JSON tags
// @Summary List tags
// @Description Returns tags across environments. Read-only admins and alert admins may list tags; alert admins need the names and IDs to scope a silence or maintenance window.
// @Tags tags
// @Produce json
// @Success 200 {array} tags.AdminTag
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/tags [get]
func (h *HandlersApi) AllTagsHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Get context data and check access. Alert admins are admitted on purpose:
	// they can already create a silence for any tag, and without the tag names
	// the Alerts page and MCP tag pickers cannot offer that scope.
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	if !h.Users.HasRoleContext(r.Context(), ctx[ctxUser], users.RoleReadOnly) &&
		!h.Users.HasRoleContext(r.Context(), ctx[ctxUser], users.RoleAlertAdmin) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	// Get tags
	tags, err := h.Tags.All()
	if err != nil {
		apiErrorResponse(w, "error getting tags", http.StatusInternalServerError, err)
		return
	}
	// Serialize and serve JSON
	log.Debug().Msgf("Returned %d tags", len(tags))
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, tags)
}

// TagEnvHandler - GET Handler to return one tag for one environment as JSON.
// Permission is scoped to env.UUID admin so non-super operators with admin
// rights on this specific environment can view its tags.
// @Summary Get environment tag
// @Description Returns one tag by name for an environment.
// @Tags tags
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param name path string true "Tag name"
// @Success 200 {object} tags.AdminTag
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/tags/{env}/{name} [get]
func (h *HandlersApi) TagEnvHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	envVar := r.PathValue("env")
	if envVar == "" {
		apiErrorResponse(w, "error getting environment", http.StatusBadRequest, nil)
		return
	}
	tagVar := r.PathValue("name")
	if tagVar == "" {
		apiErrorResponse(w, "error getting tag name", http.StatusBadRequest, nil)
		return
	}
	env, err := h.Envs.Get(envVar)
	if err != nil {
		if err.Error() == "record not found" {
			apiErrorResponse(w, "environment not found", http.StatusNotFound, err)
		} else {
			apiErrorResponse(w, "error getting environment", http.StatusInternalServerError, err)
		}
		return
	}
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	if !h.Users.CheckPermissionsContext(r.Context(), ctx[ctxUser], users.AdminLevel, env.UUID) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	exist, tag := h.Tags.ExistsGet(tagVar, env.ID)
	if !exist {
		apiErrorResponse(w, "tag not found", http.StatusNotFound, nil)
		return
	}
	log.Debug().Msg("Returned tag")
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, tag)
}

// TagsEnvHandler - GET Handler to return tags for one environment as JSON.
// Permission is scoped to env.UUID admin (see TagEnvHandler note).
// @Summary List environment tags
// @Description Returns tags for an environment.
// @Tags tags
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Success 200 {array} tags.AdminTag
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/tags/{env} [get]
func (h *HandlersApi) TagsEnvHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	envVar := r.PathValue("env")
	if envVar == "" {
		apiErrorResponse(w, "error getting environment", http.StatusBadRequest, nil)
		return
	}
	env, err := h.Envs.Get(envVar)
	if err != nil {
		if err.Error() == "record not found" {
			apiErrorResponse(w, "environment not found", http.StatusNotFound, err)
		} else {
			apiErrorResponse(w, "error getting environment", http.StatusInternalServerError, err)
		}
		return
	}
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	if !h.Users.CheckPermissionsContext(r.Context(), ctx[ctxUser], users.AdminLevel, env.UUID) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	tagList, err := h.Tags.GetByEnv(env.ID)
	if err != nil {
		apiErrorResponse(w, "error getting tags", http.StatusInternalServerError, err)
		return
	}
	// Empty list is a valid state — never return 404 on listing.
	if tagList == nil {
		tagList = []tags.AdminTag{}
	}
	log.Debug().Msgf("Returned %d tags", len(tagList))
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, tagList)
}

// TagsActionHandler - POST Handler to create / update / delete tags. The
// action arrives as a URL path segment (legacy contract retained because
// Track 6 doesn't introduce new tag routes); body validation surfaces 400
// on parse error and 409 on duplicate-name conflicts.
// @Summary Execute tag action
// @Description Creates, updates, deletes, or applies tags in an environment.
// @Tags tags
// @Accept json
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param action path string true "Tag action"
// @Param request body types.ApiTagsRequest true "Request body"
// @Success 200 {object} types.ApiDataResponse
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/tags/{env}/{action} [post]
func (h *HandlersApi) TagsActionHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	envVar := r.PathValue("env")
	if envVar == "" {
		apiErrorResponse(w, "error getting environment", http.StatusBadRequest, nil)
		return
	}
	env, err := h.Envs.Get(envVar)
	if err != nil {
		if err.Error() == "record not found" {
			apiErrorResponse(w, "environment not found", http.StatusNotFound, err)
		} else {
			apiErrorResponse(w, "error getting environment", http.StatusInternalServerError, err)
		}
		return
	}
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	if !h.Users.CheckPermissionsContext(r.Context(), ctx[ctxUser], users.AdminLevel, env.UUID) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	actionVar := r.PathValue("action")
	if actionVar == "" {
		apiErrorResponse(w, "error getting action", http.StatusBadRequest, nil)
		return
	}
	var t types.ApiTagsRequest
	if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
		apiErrorResponse(w, "error parsing POST body", http.StatusBadRequest, err)
		return
	}
	if t.Name == "" {
		apiErrorResponse(w, "tag name can not be empty", http.StatusBadRequest, nil)
		return
	}
	var returnData, auditNote string
	switch actionVar {
	case tags.ActionAdd:
		if h.Tags.ExistsByEnv(t.Name, env.ID) {
			apiErrorResponse(w, "tag with that name already exists in this environment", http.StatusConflict, nil)
			return
		}
		if err := h.Tags.NewTag(t.Name, t.Description, t.Color, t.Icon, ctx[ctxUser], env.ID, false, t.TagType, t.Custom); err != nil {
			apiErrorResponse(w, "error creating tag", http.StatusInternalServerError, err)
			return
		}
		if t.Sensitive != nil && *t.Sensitive {
			// A brand-new tag has no nodes, so there is nothing to cancel.
			created, gerr := h.Tags.Get(t.Name, env.ID)
			if gerr == nil {
				gerr = h.Tags.ChangeSensitive(&created, true)
			}
			if gerr != nil {
				apiErrorResponse(w, "error marking tag sensitive", http.StatusInternalServerError, gerr)
				return
			}
			auditNote = " (sensitive=true)"
		}
		returnData = "tag added successfully"
	case tags.ActionEdit:
		if !h.Tags.ExistsByEnv(t.Name, env.ID) {
			apiErrorResponse(w, "tag not found", http.StatusNotFound, nil)
			return
		}
		tag, err := h.Tags.Get(t.Name, env.ID)
		if err != nil {
			apiErrorResponse(w, "error getting tag", http.StatusInternalServerError, err)
			return
		}
		if t.Description != "" && t.Description != tag.Description {
			if err := h.Tags.ChangeDescription(&tag, t.Description); err != nil {
				apiErrorResponse(w, "error changing description", http.StatusInternalServerError, err)
				return
			}
		}
		if t.Color != "" && t.Color != tag.Color {
			if err := h.Tags.ChangeColor(&tag, t.Color); err != nil {
				apiErrorResponse(w, "error changing color", http.StatusInternalServerError, err)
				return
			}
		}
		if t.Icon != "" && t.Icon != tag.Icon {
			if err := h.Tags.ChangeIcon(&tag, t.Icon); err != nil {
				apiErrorResponse(w, "error changing icon", http.StatusInternalServerError, err)
				return
			}
		}
		if t.TagType != tag.TagType {
			if err := h.Tags.ChangeTagType(&tag, t.TagType); err != nil {
				apiErrorResponse(w, "error changing tag type", http.StatusInternalServerError, err)
				return
			}
			if err := h.Tags.ChangeCustom(&tag, tags.ValidateCustom(t.Custom)); err != nil {
				apiErrorResponse(w, "error changing custom", http.StatusInternalServerError, err)
				return
			}
		}
		if t.Custom != "" && t.Custom != tag.CustomTag {
			if err := h.Tags.ChangeCustom(&tag, t.Custom); err != nil {
				apiErrorResponse(w, "error changing custom", http.StatusInternalServerError, err)
				return
			}
		}
		if t.Sensitive != nil && *t.Sensitive != tag.Sensitive {
			if err := h.Tags.ChangeSensitive(&tag, *t.Sensitive); err != nil {
				apiErrorResponse(w, "error changing sensitive flag", http.StatusInternalServerError, err)
				return
			}
			auditNote = fmt.Sprintf(" (sensitive=%t)", *t.Sensitive)
			// Unmarking never cancels; marking drops grants and pending work now out of reach.
			if *t.Sensitive {
				if err := h.Users.DeleteScopeTagsForTag(tag.ID); err != nil {
					log.Err(err).Msgf("error deleting scope tag grants for tag %d", tag.ID)
				}
				var taggedIDs []uint
				if tagged, terr := h.Tags.GetTaggedNodes(tag); terr != nil {
					log.Err(terr).Msgf("error listing nodes tagged with %d", tag.ID)
				} else {
					for _, tn := range tagged {
						taggedIDs = append(taggedIDs, tn.NodeID)
					}
				}
				if err := h.cancelOutOfScope(context.Background(), taggedIDs); err != nil {
					log.Err(err).Msgf("error canceling out-of-scope pending work for tag %d", tag.ID)
				}
			}
		}
		returnData = "tag updated successfully"
	case tags.ActionRemove:
		if !h.Tags.ExistsByEnv(t.Name, env.ID) {
			apiErrorResponse(w, "tag not found", http.StatusNotFound, nil)
			return
		}
		doomed, gerr := h.Tags.Get(t.Name, env.ID)
		if gerr != nil {
			apiErrorResponse(w, "error getting tag", http.StatusInternalServerError, gerr)
			return
		}
		// Collected before the delete: afterwards the taggings are gone.
		var taggedIDs []uint
		if tagged, terr := h.Tags.GetTaggedNodes(doomed); terr != nil {
			log.Err(terr).Msgf("error listing nodes tagged with %d", doomed.ID)
		} else {
			for _, tn := range tagged {
				taggedIDs = append(taggedIDs, tn.NodeID)
			}
		}
		if err := h.Tags.DeleteGet(t.Name, env.ID); err != nil {
			apiErrorResponse(w, "error removing tag", http.StatusInternalServerError, err)
			return
		}
		// The tag is gone; a failure here only leaves harmless dangling grants.
		if err := h.Users.DeleteScopeTagsForTag(doomed.ID); err != nil {
			log.Err(err).Msgf("error deleting scope tag grants for tag %d", doomed.ID)
		}
		if err := h.cancelOutOfScope(context.Background(), taggedIDs); err != nil {
			log.Err(err).Msgf("error canceling out-of-scope pending work for tag %d", doomed.ID)
		}
		returnData = "tag removed successfully"
	default:
		apiErrorResponse(w, "invalid action", http.StatusBadRequest, nil)
		return
	}
	log.Debug().Msgf("Returned [%s]", returnData)
	h.AuditLog.TagAction(ctx[ctxUser], actionVar+" tag "+t.Name+auditNote, strings.Split(r.RemoteAddr, ":")[0], env.ID)
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, types.ApiDataResponse{Data: returnData})
}
