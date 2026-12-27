package handlers

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/pkg/carves"
	"github.com/jmpsec/osctrl/pkg/handlers"
	"github.com/jmpsec/osctrl/pkg/logging"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/utils"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// QueryTargets enumerates the target filters accepted by QueryListHandler.
// TargetHiddenActive is intentionally excluded: no UI tab references it and
// GetByEnvTargetPaged has no branch for it (mirrors Gets() which returns nothing).
var QueryTargets = map[string]bool{
	queries.TargetAll:             true,
	queries.TargetAllFull:         true,
	queries.TargetActive:          true,
	queries.TargetCompleted:       true,
	queries.TargetExpired:         true,
	queries.TargetSaved:           true,
	queries.TargetHiddenCompleted: true,
	queries.TargetDeleted:         true,
	queries.TargetHidden:          true,
}

// QueryShowHandler - GET Handler to return a single query in JSON
// @Summary Get query
// @Description Returns a single on-demand query.
// @Tags queries
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param name path string true "Query name"
// @Success 200 {object} queries.DistributedQuery
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/queries/{env}/{name} [get]
func (h *HandlersApi) QueryShowHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Extract name
	name := r.PathValue("name")
	if name == "" {
		apiErrorResponse(w, "error getting name", http.StatusBadRequest, nil)
		return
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
	if !h.canReadQueries(r.Context(), ctx[ctxUser], env.UUID, users.QueryLevel) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	// Get query by name
	query, err := h.Queries.Get(name, env.ID)
	if err != nil {
		if err.Error() == "record not found" {
			apiErrorResponse(w, "query not found", http.StatusNotFound, err)
		} else {
			apiErrorResponse(w, "error getting query", http.StatusInternalServerError, err)
		}
		return
	}
	// Queries.Get uses Find, which does not error on a miss: an empty row means not found.
	if query.ID == 0 {
		apiErrorResponse(w, "query not found", http.StatusNotFound, nil)
		return
	}
	if denied, derr := h.carveQueryDenied(r.Context(), ctx[ctxUser], env, query); derr != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, derr)
		return
	} else if denied {
		apiErrorResponse(w, "query not found", http.StatusNotFound, nil)
		return
	}
	// Targets — the creation-time scope (platform/uuid/hostname/tag rows
	// stored in the query_targets table). The legacy admin shows them
	// in a small Type/Value table on the query detail page; surface
	// them here so the SPA can render the same. Best-effort: a fetch
	// error doesn't fail the request — we still return the query.
	type queryTarget struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	}
	scope, err := h.dataScope(r.Context(), ctx[ctxUser], env.UUID)
	if err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return
	}
	targets := []queryTarget{}
	if rows, terr := h.Queries.GetTargets(name); terr == nil {
		for _, t := range rows {
			targets = append(targets, queryTarget{Type: t.Type, Value: h.scopedTargetValue(scope, env, t.Type, t.Value)})
		}
	} else {
		log.Debug().Err(terr).Msgf("query targets fetch failed for %s", name)
	}
	resp := struct {
		queries.DistributedQuery
		Targets []queryTarget `json:"targets"`
	}{
		DistributedQuery: query,
		Targets:          targets,
	}
	// Serialize and serve JSON
	log.Debug().Msgf("Returned query %s", name)
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, resp)
}

// QueriesRunHandler - POST Handler to run a query
// @Summary Run query
// @Description Starts a new distributed query. SQL that selects from the carves table with carve = 1 is recorded as a file carve and needs full carve access.
// @Tags queries
// @Accept json
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param request body types.ApiDistributedQueryRequest true "Request body"
// @Success 200 {object} types.ApiQueriesResponse
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/queries/{env} [post]
func (h *HandlersApi) QueriesRunHandler(w http.ResponseWriter, r *http.Request) {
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
	if !h.Users.CheckPermissionsContext(r.Context(), ctx[ctxUser], users.QueryLevel, env.UUID) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	var q types.ApiDistributedQueryRequest
	// Parse request JSON body
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
		apiErrorResponse(w, "error parsing POST body", http.StatusInternalServerError, err)
		return
	}
	// FIXME check validity of query
	// Query can not be empty
	if q.Query == "" {
		apiErrorResponse(w, "query can not be empty", http.StatusBadRequest, nil)
		return
	}
	if len(q.Query) > queries.MaxQueryLength {
		apiErrorResponse(w, "query too long", http.StatusBadRequest, nil)
		return
	}
	// Check if query is carve and user has permissions to carve
	if queries.IsCarveQuery(q.Query) {
		if h.Users.TierContext(r.Context(), ctx[ctxUser], env.UUID, users.CarveLevel) != users.TierFull {
			apiErrorResponse(w, "full carve tier required for carve queries", http.StatusForbidden, nil)
			return
		}
	}
	// Make sure the user has permissions to run queries in the environments
	targetEnvs, ok := h.authorizeTargetEnvs(w, r, ctx[ctxUser], users.QueryLevel, q.Environments, "queries")
	if !ok {
		return
	}
	// Raw carve SQL needs full carve tier in every target environment too.
	if queries.IsCarveQuery(q.Query) {
		for _, e := range targetEnvs {
			if e != "" && h.Users.TierContext(r.Context(), ctx[ctxUser], e, users.CarveLevel) != users.TierFull {
				apiErrorResponse(w, "full carve tier required for carve queries", http.StatusForbidden, nil)
				return
			}
		}
	}
	expTime := queries.QueryExpiration(q.ExpHours)
	if q.ExpHours == 0 {
		expTime = time.Time{}
	}
	// Prepare data for the handler code
	data := handlers.ProcessingQuery{
		Envs:      targetEnvs,
		Platforms: q.Platforms,
		UUIDs:     q.UUIDs,
		Hosts:     q.Hosts,
		Tags:      q.Tags,
		EnvID:     env.ID,
	}
	manager := handlers.Managers{
		Settings: h.Settings,
		Nodes:    h.Nodes,
		Envs:     h.Envs,
		Tags:     h.Tags,
	}
	targetNodesID, err := handlers.CreateQueryCarve(data, manager, queries.DistributedQuery{})
	// A missing named node must look like an out-of-scope one.
	if errors.Is(err, gorm.ErrRecordNotFound) {
		apiErrorResponse(w, "node not found", http.StatusNotFound, nil)
		return
	}
	if err != nil {
		apiErrorResponse(w, "error creating query", http.StatusInternalServerError, err)
		return
	}
	targetNodesID, err = h.scopeTargets(r.Context(), ctx[ctxUser], users.QueryLevel, data, targetNodesID)
	if errors.Is(err, errNodeOutOfScope) {
		apiErrorResponse(w, "node not found", http.StatusNotFound, nil)
		return
	}
	if err != nil {
		apiErrorResponse(w, "error scoping targets", http.StatusInternalServerError, err)
		return
	}
	targetRows, err := handlers.BuildQueryTargetRecords(data, manager)
	if err != nil {
		apiErrorResponse(w, "error creating query targets", http.StatusInternalServerError, err)
		return
	}

	// Prepare and create new query. Target rows and node-query rows are
	// committed atomically so TLS never sees a half-built query with Expected=0.
	queryName, queryType := carves.NameAndType(q.Query)
	newQuery := queries.DistributedQuery{
		Query:         q.Query,
		Name:          queryName,
		Creator:       ctx[ctxUser],
		Expected:      len(targetNodesID),
		Active:        true,
		Expiration:    expTime,
		Hidden:        q.Hidden,
		Type:          queryType,
		EnvironmentID: env.ID,
	}
	if err := h.DB.Transaction(func(tx *gorm.DB) error {
		queryStore := &queries.Queries{DB: tx}
		if err := queryStore.Create(&newQuery); err != nil {
			return err
		}
		if len(targetNodesID) != 0 {
			if err := queryStore.CreateNodeQueries(targetNodesID, newQuery.ID); err != nil {
				log.Err(err).Msgf("error creating node queries for query %s", newQuery.Name)
				return err
			}
		}
		for _, target := range targetRows {
			if err := queryStore.CreateTarget(newQuery.Name, target.Type, target.Value); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		apiErrorResponse(w, "error creating query", http.StatusInternalServerError, err)
		return
	}
	// The commit is durable even if the HTTP request was canceled.
	h.Queries.Cache.InvalidateMany(context.Background(), targetNodesID)
	// Return query name as serialized response
	log.Debug().Msgf("Created query %s with id %d", newQuery.Name, newQuery.ID)
	if queryType == queries.CarveQueryType {
		h.AuditLog.NewCarve(ctx[ctxUser], newQuery.Query, strings.Split(r.RemoteAddr, ":")[0], env.ID)
	} else {
		h.AuditLog.NewQuery(ctx[ctxUser], newQuery.Query, strings.Split(r.RemoteAddr, ":")[0], env.ID)
	}
	h.Queries.NotifyChange(newQuery.Name, env.ID)
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, types.ApiQueriesResponse{Name: newQuery.Name})
}

// QueriesActionHandler - POST Handler to delete/expire a query
// @Summary Execute query action
// @Description Deletes, expires, or otherwise acts on an on-demand query.
// @Tags queries
// @Accept json
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param action path string true "Query action"
// @Param name path string true "Query name"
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
// @Router /api/v1/queries/{env}/{action}/{name} [post]
func (h *HandlersApi) QueriesActionHandler(w http.ResponseWriter, r *http.Request) {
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
	var msgReturn string
	// Extract action
	actionVar := r.PathValue("action")
	if actionVar == "" {
		apiErrorResponse(w, "error getting action", http.StatusBadRequest, nil)
		return
	}
	// Query can not be empty
	nameVar := r.PathValue("name")
	if nameVar == "" {
		apiErrorResponse(w, "name can not be empty", http.StatusBadRequest, nil)
		return
	}
	// Check if query exists
	if !h.Queries.Exists(nameVar, env.ID) {
		apiErrorResponse(w, "query not found", http.StatusNotFound, nil)
		return
	}
	switch actionVar {
	case settings.QueryDelete:
		if err := h.Queries.Delete(nameVar, env.ID); err != nil {
			apiErrorResponse(w, "error deleting query", http.StatusInternalServerError, err)
			return
		}
		msgReturn = fmt.Sprintf("query %s deleted successfully", nameVar)
	case settings.QueryExpire:
		if err := h.Queries.Expire(nameVar, env.ID); err != nil {
			apiErrorResponse(w, "error expiring query", http.StatusInternalServerError, err)
			return
		}
		msgReturn = fmt.Sprintf("query %s expired successfully", nameVar)
	case settings.QueryComplete:
		if err := h.Queries.Complete(nameVar, env.ID); err != nil {
			apiErrorResponse(w, "error completing query", http.StatusInternalServerError, err)
			return
		}
		msgReturn = fmt.Sprintf("query %s completed successfully", nameVar)
	default:
		apiErrorResponse(w, "invalid action", http.StatusBadRequest, fmt.Errorf("unknown query action %q", actionVar))
		return
	}
	// Return message as serialized response
	log.Debug().Msgf("Returned message %s", msgReturn)
	h.AuditLog.QueryAction(ctx[ctxUser], actionVar+" query "+nameVar, strings.Split(r.RemoteAddr, ":")[0], env.ID)
	h.Queries.NotifyChange(nameVar, env.ID)
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, types.ApiGenericResponse{Message: msgReturn})
}

// AllQueriesShowHandler - GET Handler to return all queries in JSON
// @Summary List queries
// @Description Returns on-demand queries for an environment.
// @Tags queries
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Success 200 {array} queries.DistributedQuery
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/queries/{env} [get]
// @Router /api/v1/all-queries/{env} [get]
func (h *HandlersApi) AllQueriesShowHandler(w http.ResponseWriter, r *http.Request) {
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
	if !h.canReadQueries(r.Context(), ctx[ctxUser], env.UUID, users.QueryLevel) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	// Get queries
	queries, err := h.Queries.GetQueries(queries.TargetCompleted, env.ID)
	if err != nil {
		apiErrorResponse(w, "error getting queries", http.StatusInternalServerError, err)
		return
	}
	if len(queries) == 0 {
		apiErrorResponse(w, "no queries", http.StatusNotFound, nil)
		return
	}
	// Serialize and serve JSON
	log.Debug().Msgf("Returned %d queries", len(queries))
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, queries)
}

// QueryListHandler - GET Handler to return queries in JSON by target and environment (paginated)
//
// Query params: page, page_size, q (free-text search), sort (column key), dir (asc|desc)
// @Summary List paginated queries
// @Description Returns paginated on-demand queries by target and environment.
// @Tags queries
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param target path string true "Query target filter"
// @Param page query int false "Page number"
// @Param page_size query int false "Page size"
// @Param q query string false "Search query"
// @Param sort query string false "Sort field"
// @Param order query string false "Sort order"
// @Success 200 {object} types.QueriesPagedResponse
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/queries/{env}/list/{target} [get]
func (h *HandlersApi) QueryListHandler(w http.ResponseWriter, r *http.Request) {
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
	if !h.canReadQueries(r.Context(), ctx[ctxUser], env.UUID, users.QueryLevel) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	// Extract target
	targetVar := r.PathValue("target")
	if targetVar == "" {
		apiErrorResponse(w, "error with target", http.StatusBadRequest, nil)
		return
	}
	// Verify target
	if !QueryTargets[targetVar] {
		apiErrorResponse(w, "invalid target", http.StatusBadRequest, nil)
		return
	}
	// Parse pagination / search / sort params
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	search := q.Get("q")
	sortCol := q.Get("sort")
	desc := strings.ToLower(q.Get("dir")) != "asc"

	// Clamp pagination once at the handler so the response echoes effective
	// values; the package function still clamps defensively.
	if pageSize <= 0 {
		pageSize = 50
	}
	if pageSize > 500 {
		pageSize = 500
	}
	if page <= 0 {
		page = 1
	}

	result, err := h.Queries.GetByEnvTargetPaged(env.ID, targetVar, queries.StandardQueryType, search, page, pageSize, sortCol, desc)
	if err != nil {
		apiErrorResponse(w, "error getting queries", http.StatusInternalServerError, err)
		return
	}

	// Empty result is a valid state — return HTTP 200 with empty items.
	items := result.Items
	if items == nil {
		items = []queries.DistributedQuery{}
	}
	var totalPages int
	if result.TotalItems > 0 {
		totalPages = int((result.TotalItems + int64(pageSize) - 1) / int64(pageSize))
	}

	resp := types.QueriesPagedResponse{
		Items:      items,
		Page:       page,
		PageSize:   pageSize,
		TotalItems: result.TotalItems,
		TotalPages: totalPages,
	}

	// Serialize and serve JSON
	log.Debug().Msgf("Returned %d queries (page %d of %d)", len(items), page, totalPages)
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, resp)
}

// QueryResultsHandler - GET Handler to return paginated query results in JSON
//
// Path:   /api/v1/queries/{env}/results/{name}
// Params: page, page_size, since (RFC3339 timestamp; unparseable → ignored)
//
// Empty results are a valid state and return HTTP 200 with items: [].
// @Summary Get query results
// @Description Returns paginated results for an on-demand query.
// @Tags queries
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param name path string true "Query name"
// @Param page query int false "Page number"
// @Param page_size query int false "Page size"
// @Param since query string false "RFC3339 lower bound"
// @Success 200 {object} types.QueryResultsResponse
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/queries/{env}/results/{name} [get]
func (h *HandlersApi) QueryResultsHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Extract name
	name := r.PathValue("name")
	if name == "" {
		apiErrorResponse(w, "error getting name", http.StatusBadRequest, nil)
		return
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
	if !h.canReadQueries(r.Context(), ctx[ctxUser], env.UUID, users.QueryLevel) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	scope, err := h.resultScope(r.Context(), ctx[ctxUser], env, name)
	if err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return
	}
	filter, err := scope.ResultFilter(h.DB, env.Name)
	if err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return
	}
	// Verify the named query belongs to THIS env. logging.GetQueryResults
	// filters on `name` only — without this gate a user with QueryLevel on
	// env A could pull results from env B by passing B's query name in
	// A's URL.
	if !h.Queries.Exists(name, env.ID) {
		apiErrorResponse(w, "query not found", http.StatusNotFound, nil)
		return
	}

	if cq, gerr := h.Queries.Get(name, env.ID); gerr != nil {
		apiErrorResponse(w, "error getting query", http.StatusInternalServerError, gerr)
		return
	} else if denied, derr := h.carveQueryDenied(r.Context(), ctx[ctxUser], env, cq); derr != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, derr)
		return
	} else if denied {
		apiErrorResponse(w, "query not found", http.StatusNotFound, nil)
		return
	}
	// Parse pagination + since cursor
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	if pageSize <= 0 {
		pageSize = 100
	}
	if pageSize > 1000 {
		pageSize = 1000
	}
	if page <= 0 {
		page = 1
	}
	var since time.Time
	var sinceEcho string
	if s := strings.TrimSpace(q.Get("since")); s != "" {
		if t, perr := time.Parse(time.RFC3339, s); perr == nil {
			since = t
			sinceEcho = s
		}
	}

	items, total, err := h.logReader().QueryResults(env.UUID, name, filter, since, page, pageSize)
	if err != nil {
		apiErrorResponse(w, "error getting query results", http.StatusInternalServerError, err)
		return
	}
	if items == nil {
		items = []map[string]any{}
	}
	var totalPages int
	if total > 0 {
		totalPages = int((total + int64(pageSize) - 1) / int64(pageSize))
	}
	resp := types.QueryResultsResponse{
		Items:      items,
		Page:       page,
		PageSize:   pageSize,
		TotalItems: total,
		TotalPages: totalPages,
		Since:      sinceEcho,
	}
	log.Debug().Msgf("Returned query results for %s (page %d of %d, %d rows)", name, page, totalPages, len(items))
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, resp)
}

// QueryResultsCSVHandler - GET Handler to stream query results as CSV
//
// Path: /api/v1/queries/{env}/results/csv/{name}
//
// (The `.csv` lives as a literal path segment before `{name}` because Go's
// ServeMux grammar requires wildcards to end at `/` or end-of-pattern, so
// `{name}.csv` is a parse error at registration time.)
// @Summary Export query results CSV
// @Description Streams query results as CSV.
// @Tags queries
// @Produce text/csv
// @Param env path string true "Environment name or UUID"
// @Param name path string true "Query name"
// @Success 200 {string} string
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/queries/{env}/results/csv/{name} [get]
func (h *HandlersApi) QueryResultsCSVHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	name := r.PathValue("name")
	if name == "" {
		apiErrorResponse(w, "error getting name", http.StatusBadRequest, nil)
		return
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
	if !h.canReadQueries(r.Context(), ctx[ctxUser], env.UUID, users.QueryLevel) {
		apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use API by user %s", ctx[ctxUser]))
		return
	}
	scope, err := h.resultScope(r.Context(), ctx[ctxUser], env, name)
	if err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return
	}
	filter, err := scope.ResultFilter(h.DB, env.Name)
	if err != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, err)
		return
	}
	// Verify the named query belongs to THIS env. See the matching gate
	// in QueryResultsHandler for the rationale.
	if !h.Queries.Exists(name, env.ID) {
		apiErrorResponse(w, "query not found", http.StatusNotFound, nil)
		return
	}
	if cq, gerr := h.Queries.Get(name, env.ID); gerr != nil {
		apiErrorResponse(w, "error getting query", http.StatusInternalServerError, gerr)
		return
	} else if denied, derr := h.carveQueryDenied(r.Context(), ctx[ctxUser], env, cq); derr != nil {
		apiErrorResponse(w, "error getting access", http.StatusInternalServerError, derr)
		return
	} else if denied {
		apiErrorResponse(w, "query not found", http.StatusNotFound, nil)
		return
	}
	// Pass 1 (streaming): walk every row, collect the union of column names.
	// We only retain column names here — never the row data — to keep memory at O(columns).
	colSet := make(map[string]struct{})
	if err := h.logReader().StreamQueryResults(env.UUID, name, filter, func(row logging.OsqueryQueryData) error {
		var cols map[string]string
		if err := json.Unmarshal([]byte(row.Data), &cols); err != nil {
			cols = map[string]string{"data": row.Data}
		}
		for k := range cols {
			colSet[k] = struct{}{}
		}
		return nil
	}); err != nil {
		apiErrorResponse(w, "error getting query results", http.StatusInternalServerError, err)
		return
	}
	headers := make([]string, 0, len(colSet)+1)
	headers = append(headers, "uuid")
	sortedCols := make([]string, 0, len(colSet))
	for k := range colSet {
		sortedCols = append(sortedCols, k)
	}
	sort.Strings(sortedCols)
	headers = append(headers, sortedCols...)

	// Set response headers BEFORE writing any body.
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name+".csv"))

	cw := csv.NewWriter(w)
	flusher, _ := w.(http.Flusher)
	if err := cw.Write(headers); err != nil {
		log.Err(err).Msgf("error writing CSV header for %s", name)
		return
	}
	cw.Flush()
	if flusher != nil {
		flusher.Flush()
	}

	// Pass 2 (streaming): write data rows, flushing after each so bytes reach the client incrementally.
	rowCount := 0
	if err := h.logReader().StreamQueryResults(env.UUID, name, filter, func(row logging.OsqueryQueryData) error {
		var cols map[string]string
		if err := json.Unmarshal([]byte(row.Data), &cols); err != nil {
			cols = map[string]string{"data": row.Data}
		}
		record := make([]string, len(headers))
		record[0] = row.UUID
		for i, col := range sortedCols {
			record[i+1] = cols[col]
		}
		if werr := cw.Write(record); werr != nil {
			return werr
		}
		cw.Flush()
		if flusher != nil {
			flusher.Flush()
		}
		rowCount++
		return nil
	}); err != nil {
		// Headers already sent; we can only log and stop.
		log.Err(err).Msgf("error streaming CSV rows for %s", name)
		return
	}
	log.Debug().Msgf("Exported CSV for query %s (%d rows)", name, rowCount)
	h.AuditLog.Visit(ctx[ctxUser], r.URL.Path, strings.Split(r.RemoteAddr, ":")[0], env.ID)
}

// OsqueryTablesHandler - GET Handler to return the osquery schema tables
//
// Path: /api/v1/osquery/tables
// The schema is global (not env-scoped). Requires any authenticated user.
// Responses are cache-able for one hour since the schema rarely changes.
// @Summary List osquery tables
// @Description Returns the osquery schema table metadata known to the API.
// @Tags osquery
// @Produce json
// @Success 200 {array} types.OsqueryTable
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 429 {object} types.ApiErrorResponse "Too many requests"
// @Failure 500 {object} types.ApiErrorResponse "Internal server error"
// @Failure 503 {object} types.ApiErrorResponse "Service unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/osquery/tables [get]
func (h *HandlersApi) OsqueryTablesHandler(w http.ResponseWriter, r *http.Request) {
	// Debug HTTP if enabled
	if h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	w.Header().Set("Cache-Control", "private, max-age=3600")
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, h.OsqueryTables)
}

// authorizeTargetEnvs resolves each requested target environment (name or
// UUID) and checks level against its UUID, so a leftover permission row keyed
// by a name grants nothing. It returns the UUIDs to target, in request order.
// Blank entries pass through unresolved and are checked as before (targeting
// skips them). On failure the error response has been written.
func (h *HandlersApi) authorizeTargetEnvs(w http.ResponseWriter, r *http.Request, user string, level users.AccessLevel, ids []string, what string) ([]string, bool) {
	res := make([]string, 0, len(ids))
	for _, e := range ids {
		target := e
		if e != "" {
			env, err := h.Envs.Get(e)
			if errors.Is(err, gorm.ErrRecordNotFound) {
				apiErrorResponse(w, "environment not found: "+e, http.StatusNotFound, err)
				return nil, false
			}
			if err != nil {
				apiErrorResponse(w, "error getting environment", http.StatusInternalServerError, err)
				return nil, false
			}
			target = env.UUID
		}
		if !h.Users.CheckPermissionsContext(r.Context(), user, level, target) {
			apiErrorResponse(w, fmt.Sprintf("%s has insufficient permissions to run %s in environment %s", user, what, e), http.StatusForbidden, nil)
			return nil, false
		}
		res = append(res, target)
	}
	return res, true
}
