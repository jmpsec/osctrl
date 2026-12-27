package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/osquery"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/utils"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// configVersionsEnv resolves the {env} path value for an environment admin. It
// writes the error response and returns false when refused.
func (h *HandlersApi) configVersionsEnv(w http.ResponseWriter, r *http.Request) (environments.TLSEnvironment, ContextValue, bool) {
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	env, err := h.Envs.Get(r.PathValue("env"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			apiErrorResponse(w, "environment not found", http.StatusNotFound, err)
		} else {
			apiErrorResponse(w, "error getting environment", http.StatusInternalServerError, err)
		}
		return env, ctx, false
	}
	if !h.canManageEnv(r, ctx[ctxUser], env.UUID) {
		h.denyEnv(w, r, ctx, env.ID, "env admin required for configuration versions")
		return env, ctx, false
	}
	return env, ctx, true
}

// configVersion resolves the {id} path value to a version of env. It writes the
// error response and returns false when there is none.
func (h *HandlersApi) configVersion(w http.ResponseWriter, r *http.Request, env environments.TLSEnvironment) (environments.ConfigVersion, bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if err != nil {
		apiErrorResponse(w, "invalid id", http.StatusBadRequest, err)
		return environments.ConfigVersion{}, false
	}
	version, err := h.Envs.ConfigVersion(env.ID, uint(id))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			apiErrorResponse(w, "configuration version not found", http.StatusNotFound, err)
		} else {
			apiErrorResponse(w, "error getting configuration version", http.StatusInternalServerError, err)
		}
		return version, false
	}
	return version, true
}

// EnvConfigVersionsHandler - GET handler for the configuration history of an environment
// @Summary List environment config versions
// @Description Returns the recorded versions of an environment's osquery configuration, newest first, without their content. The newest 50 are kept.
// @Tags environments
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Success 200 {array} environments.ConfigVersion
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Security ApiKeyAuth
// @Router /api/v1/environments/config-versions/{env} [get]
func (h *HandlersApi) EnvConfigVersionsHandler(w http.ResponseWriter, r *http.Request) {
	env, _, ok := h.configVersionsEnv(w, r)
	if !ok {
		return
	}
	versions, err := h.Envs.ConfigVersions(env.ID)
	if err != nil {
		apiErrorResponse(w, "error getting configuration versions", http.StatusInternalServerError, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, versions)
}

// EnvConfigVersionHandler - GET handler for one configuration version with its content
// @Summary Get environment config version
// @Description Returns one recorded version of an environment's osquery configuration with its content.
// @Tags environments
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param id path int true "Version ID"
// @Success 200 {object} environments.ConfigVersion
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Security ApiKeyAuth
// @Router /api/v1/environments/config-versions/{env}/version/{id} [get]
func (h *HandlersApi) EnvConfigVersionHandler(w http.ResponseWriter, r *http.Request) {
	env, _, ok := h.configVersionsEnv(w, r)
	if !ok {
		return
	}
	version, ok := h.configVersion(w, r, env)
	if !ok {
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, version)
}

// EnvConfigVersionRestoreHandler - POST handler to restore a configuration version
// @Summary Restore environment config version
// @Description Makes a recorded version the environment's osquery configuration again. Flags are not part of a version and stay as they are. The restore is recorded as a new version.
// @Tags environments
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param id path int true "Version ID"
// @Success 200 {object} types.EnvConfigResponse
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Security ApiKeyAuth
// @Router /api/v1/environments/config-versions/{env}/version/{id}/restore [post]
func (h *HandlersApi) EnvConfigVersionRestoreHandler(w http.ResponseWriter, r *http.Request) {
	env, ctx, ok := h.configVersionsEnv(w, r)
	if !ok {
		return
	}
	version, ok := h.configVersion(w, r, env)
	if !ok {
		return
	}
	if err := h.Envs.RestoreConfigVersion(env.UUID, ctx[ctxUser], version.ID); err != nil {
		apiErrorResponse(w, "error restoring configuration version", http.StatusInternalServerError, err)
		return
	}
	h.invalidateEnvCache(r.Context(), env.UUID)
	h.AuditLog.ConfAction(ctx[ctxUser], environments.RestoreAuditLine(version.ID, env.Name), strings.Split(r.RemoteAddr, ":")[0], env.ID)
	updated, err := h.Envs.Get(env.UUID)
	if err != nil {
		apiErrorResponse(w, "error getting environment", http.StatusInternalServerError, fmt.Errorf("configuration restored: %w", err))
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, h.envConfigResponse(updated))
}

func (h *HandlersApi) envConfigResponse(env environments.TLSEnvironment) types.EnvConfigResponse {
	warnings, err := osquery.CheckQueries(h.OsqueryTables, env.Schedule, env.Packs, env.ATC)
	if err != nil {
		log.Warn().Err(err).Msgf("could not check the queries of environment %s", env.UUID)
	}
	return types.EnvConfigResponse{
		Options:    env.Options,
		Schedule:   env.Schedule,
		Packs:      env.Packs,
		Decorators: env.Decorators,
		ATC:        env.ATC,
		Flags:      env.Flags,
		Warnings:   warnings,
	}
}
