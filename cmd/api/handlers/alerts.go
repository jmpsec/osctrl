package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/pkg/alerts"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/servicecommands"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/utils"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

// alerts.go — management API for the alerting subsystem: rules CRUD,
// channels CRUD, history read, channel type registry, and the apply
// (hot-reload) command. Mirrors the log-sinks handler surface.

const alertsCommandTTL = logSinksCommandTTL

// alertRuleDTO is the JSON shape returned to clients.
type alertRuleDTO struct {
	ID              uint   `json:"id"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
	Name            string `json:"name"`
	EnvironmentID   uint   `json:"environment_id"`
	Source          string `json:"source"`
	NodeUUID        string `json:"node_uuid"`
	MatchType       string `json:"match_type"`
	MatchField      string `json:"match_field"`
	MatchValue      string `json:"match_value"`
	StatusSeverity  string `json:"status_severity"`
	VulnMinSeverity string `json:"vuln_min_severity"`
	CooldownMinutes int    `json:"cooldown_minutes"`
	GroupBy         string `json:"group_by"`
	DigestMinutes   int    `json:"digest_minutes"`
	ChannelIDs      []uint `json:"channel_ids"`
	Enabled         bool   `json:"enabled"`
	Info            string `json:"info"`
}

func toAlertRuleDTO(r alerts.AlertRule) alertRuleDTO {
	ids, _ := alerts.DecodeChannelIDs(r.ChannelIDs)
	return alertRuleDTO{
		ID:              r.ID,
		CreatedAt:       r.CreatedAt.Format(time.RFC3339),
		UpdatedAt:       r.UpdatedAt.Format(time.RFC3339),
		Name:            r.Name,
		EnvironmentID:   r.EnvironmentID,
		Source:          r.Source,
		NodeUUID:        r.NodeUUID,
		MatchType:       r.MatchType,
		MatchField:      r.MatchField,
		MatchValue:      r.MatchValue,
		StatusSeverity:  r.StatusSeverity,
		VulnMinSeverity: r.VulnMinSeverity,
		CooldownMinutes: r.CooldownMinutes,
		GroupBy:         r.GroupBy,
		DigestMinutes:   r.DigestMinutes,
		ChannelIDs:      ids,
		Enabled:         r.Enabled,
		Info:            r.Info,
	}
}

// alertChannelDTO is the JSON shape returned to clients. Config is a
// decoded object with secrets redacted unless reveal=1.
type alertChannelDTO struct {
	ID            uint            `json:"id"`
	CreatedAt     string          `json:"created_at"`
	UpdatedAt     string          `json:"updated_at"`
	Name          string          `json:"name"`
	EnvironmentID uint            `json:"environment_id"`
	Type          string          `json:"type"`
	Enabled       bool            `json:"enabled"`
	Config        json.RawMessage `json:"config" swaggertype:"object"`
	Info          string          `json:"info"`
}

func toAlertChannelDTO(c alerts.AlertChannel, reveal bool) alertChannelDTO {
	cfg := c.Config
	if !reveal {
		cfg = alerts.RedactedChannelConfig(c.Type, c.Config)
	}
	return alertChannelDTO{
		ID:            c.ID,
		CreatedAt:     c.CreatedAt.Format(time.RFC3339),
		UpdatedAt:     c.UpdatedAt.Format(time.RFC3339),
		Name:          c.Name,
		EnvironmentID: c.EnvironmentID,
		Type:          c.Type,
		Enabled:       c.Enabled,
		Config:        json.RawMessage(cfg),
		Info:          c.Info,
	}
}

func (h *HandlersApi) requireAlertsRole(w http.ResponseWriter, r *http.Request, roles ...users.GlobalRole) (string, bool) {
	ctx := r.Context().Value(ContextKey(contextAPI)).(ContextValue)
	for _, role := range roles {
		if h.Users.HasRoleContext(r.Context(), ctx[ctxUser], role) {
			return ctx[ctxUser], true
		}
	}
	apiErrorResponse(w, "no access", http.StatusForbidden, fmt.Errorf("attempt to use alerts API by user %s", ctx[ctxUser]))
	return "", false
}

// requireAlertsRead allows alert admins and read-only admins.
func (h *HandlersApi) requireAlertsRead(w http.ResponseWriter, r *http.Request) (string, bool) {
	return h.requireAlertsRole(w, r, users.RoleAlertAdmin, users.RoleReadOnly)
}

// requireAlertsWrite allows alert admins only.
func (h *HandlersApi) requireAlertsWrite(w http.ResponseWriter, r *http.Request) (string, bool) {
	return h.requireAlertsRole(w, r, users.RoleAlertAdmin)
}

// Santa events carry file paths and user names from the endpoints, and drift
// details carry values nodes reported from a scheduled query, so their rules
// are gated like log content.
var logContentSources = []string{alerts.SourceResultLog, alerts.SourceQueryLog, alerts.SourceStatusLog, alerts.SourceSantaEvent,
	alerts.SourceBaselineDrift}

func isLogContentSource(source string) bool {
	for _, s := range logContentSources {
		if s == source {
			return true
		}
	}
	return false
}

// denyLogContent answers 403 unless the caller is a superuser. Log-content
// matches put log data in channels and history, so every path that creates,
// changes, deletes or reads such rules (or their channels) needs it.
// Rule create/update/delete use canLogContentRule instead; channel update/delete and history stay superuser-only.
func (h *HandlersApi) denyLogContent(w http.ResponseWriter, r *http.Request, user string) bool {
	if h.Users.HasRoleContext(r.Context(), user, users.RoleSuperuser) {
		return false
	}
	apiErrorResponse(w, "log-content alert rules require superuser", http.StatusForbidden, fmt.Errorf("attempt to manage log-content alert rule by user %s", user))
	return true
}

// canLogContentRule allows a superuser, or a caller with full query tier in
// the rule's environment (never for all-environments rules, envID 0). It
// fails closed when the environment cannot be resolved.
func (h *HandlersApi) canLogContentRule(ctx context.Context, user string, envID uint) bool {
	if h.Users.HasRoleContext(ctx, user, users.RoleSuperuser) {
		return true
	}
	if envID == 0 || h.Envs == nil {
		return false
	}
	env, err := h.Envs.GetByID(envID)
	if err != nil {
		return false
	}
	return h.Users.TierContext(ctx, user, env.UUID, users.QueryLevel) == users.TierFull
}

// requireLogContentRuleAllowed answers 403 when a rule on a log-content source
// is out of the caller's reach.
func (h *HandlersApi) requireLogContentRuleAllowed(w http.ResponseWriter, r *http.Request, user, source string, envID uint) bool {
	if !isLogContentSource(source) || h.canLogContentRule(r.Context(), user, envID) {
		return true
	}
	apiErrorResponse(w, "log-content alert rules require full query tier", http.StatusForbidden, fmt.Errorf("attempt to manage log-content alert rule by user %s", user))
	return false
}

// logContentRules lists the rules whose source carries log content, in one query.
func logContentRules(mgr *alerts.Manager) ([]alerts.AlertRule, error) {
	var rules []alerts.AlertRule
	err := mgr.DB.Where("source IN ?", logContentSources).Find(&rules).Error
	return rules, err
}

// requireChannelNotLogContent refuses non-superusers a channel that any log-content rule sends to.
func (h *HandlersApi) requireChannelNotLogContent(w http.ResponseWriter, r *http.Request, mgr *alerts.Manager, user string, channelID uint) bool {
	if h.Users.HasRoleContext(r.Context(), user, users.RoleSuperuser) {
		return true
	}
	rules, err := logContentRules(mgr)
	if err != nil {
		apiErrorResponse(w, "error checking alert rules", http.StatusInternalServerError, err)
		return false
	}
	for _, rule := range rules {
		ids, err := alerts.DecodeChannelIDs(rule.ChannelIDs)
		if err != nil {
			// Fail closed: a malformed rule might route to this channel.
			return !h.denyLogContent(w, r, user)
		}
		for _, cid := range ids {
			if cid == channelID {
				return !h.denyLogContent(w, r, user)
			}
		}
	}
	return true
}

// canReveal honors reveal=1 for superusers only; everyone else gets redacted secrets.
func (h *HandlersApi) canReveal(r *http.Request, user string) bool {
	return parseReveal(r) && h.Users.HasRoleContext(r.Context(), user, users.RoleSuperuser)
}

func (h *HandlersApi) alertsMgr(w http.ResponseWriter) (*alerts.Manager, bool) {
	if h.Alerts == nil {
		apiErrorResponse(w, "alerts not enabled", http.StatusServiceUnavailable, nil)
		return nil, false
	}
	return h.Alerts, true
}

// ─────────────────────────────── rules ───────────────────────────────

// AlertRulesListHandler — GET /api/v1/alerts/rules?env={id}
//
// @Summary List alert rules
// @Description Returns alert rule rows, optionally filtered by environment.
// @Tags alerts
// @Produce json
// @Param env query int false "Environment ID; omit to list all"
// @Success 200 {array} alertRuleDTO
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/rules [get]
func (h *HandlersApi) AlertRulesListHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	_, ok := h.requireAlertsRead(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	envID, err := parseEnvFilter(r)
	if err != nil {
		apiErrorResponse(w, "invalid env filter", http.StatusBadRequest, err)
		return
	}
	rows, err := mgr.ListRules(envID)
	if err != nil {
		apiErrorResponse(w, "error listing alert rules", http.StatusInternalServerError, err)
		return
	}
	out := make([]alertRuleDTO, 0, len(rows))
	for _, row := range rows {
		out = append(out, toAlertRuleDTO(row))
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, out)
}

// AlertRuleGetHandler — GET /api/v1/alerts/rules/{id}
//
// @Summary Get one alert rule
// @Description Returns a single alert rule by ID.
// @Tags alerts
// @Produce json
// @Param id path int true "Rule ID"
// @Success 200 {object} alertRuleDTO
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/rules/{id} [get]
func (h *HandlersApi) AlertRuleGetHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	_, ok := h.requireAlertsRead(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	id, err := parseAlertID(r, "id")
	if err != nil {
		apiErrorResponse(w, "invalid rule id", http.StatusBadRequest, err)
		return
	}
	row, err := mgr.GetRule(id)
	if err != nil {
		respondAlertsErr(w, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, toAlertRuleDTO(row))
}

// AlertRulesCreateHandler — POST /api/v1/alerts/rules
//
// @Summary Create an alert rule
// @Description Creates a new alert rule for the given environment (or global when environment_id is 0).
// @Tags alerts
// @Accept json
// @Produce json
// @Param request body types.AlertRuleCreateRequest true "Request body"
// @Success 201 {object} alertRuleDTO
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/rules [post]
func (h *HandlersApi) AlertRulesCreateHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	user, ok := h.requireAlertsWrite(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	var body types.AlertRuleCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		apiErrorResponse(w, "error parsing request body", http.StatusBadRequest, err)
		return
	}
	if !h.requireLogContentRuleAllowed(w, r, user, body.Source, body.EnvironmentID) {
		return
	}
	if !h.featureRuleAllowed(w, body.Source) {
		return
	}
	row, err := mgr.CreateRule(alerts.AlertRule{
		Name:            body.Name,
		EnvironmentID:   body.EnvironmentID,
		Source:          body.Source,
		NodeUUID:        strings.TrimSpace(body.NodeUUID),
		MatchType:       body.MatchType,
		MatchField:      body.MatchField,
		MatchValue:      body.MatchValue,
		StatusSeverity:  body.StatusSeverity,
		VulnMinSeverity: body.VulnMinSeverity,
		CooldownMinutes: body.CooldownMinutes,
		GroupBy:         body.GroupBy,
		DigestMinutes:   body.DigestMinutes,
		ChannelIDs:      alerts.EncodeChannelIDs(body.ChannelIDs),
		Enabled:         body.Enabled,
		Info:            body.Info,
	})
	if err != nil {
		respondAlertsErr(w, err)
		return
	}
	h.AuditLog.SettingsAction(user, fmt.Sprintf("created alert rule %q (source %s, env %d)", row.Name, row.Source, row.EnvironmentID), strings.Split(r.RemoteAddr, ":")[0])
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusCreated, toAlertRuleDTO(row))
}

// AlertRulesUpdateHandler — PUT /api/v1/alerts/rules/{id}
//
// @Summary Update an alert rule
// @Description Replaces an existing alert rule's mutable fields.
// @Tags alerts
// @Accept json
// @Produce json
// @Param id path int true "Rule ID"
// @Param request body types.AlertRuleCreateRequest true "Request body"
// @Success 200 {object} alertRuleDTO
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/rules/{id} [put]
func (h *HandlersApi) AlertRulesUpdateHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	user, ok := h.requireAlertsWrite(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	id, err := parseAlertID(r, "id")
	if err != nil {
		apiErrorResponse(w, "invalid rule id", http.StatusBadRequest, err)
		return
	}
	var body types.AlertRuleCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		apiErrorResponse(w, "error parsing request body", http.StatusBadRequest, err)
		return
	}
	existing, existErr := mgr.GetRule(id)
	if existErr != nil {
		respondAlertsErr(w, existErr)
		return
	}
	// The environment never changes on update, so the effective state is the
	// new source in the stored environment.
	if body.EnvironmentID != 0 && body.EnvironmentID != existing.EnvironmentID {
		apiErrorResponse(w, "rule environment cannot be changed", http.StatusBadRequest, fmt.Errorf("attempt to move alert rule %d to environment %d", id, body.EnvironmentID))
		return
	}
	if !h.requireLogContentRuleAllowed(w, r, user, existing.Source, existing.EnvironmentID) ||
		!h.requireLogContentRuleAllowed(w, r, user, body.Source, existing.EnvironmentID) {
		return
	}
	// Only turning a rule into a vulnerability or drift rule needs the
	// feature: an existing one stays editable, so it can be disabled while
	// the feature is off.
	if body.Source != existing.Source {
		if !h.featureRuleAllowed(w, body.Source) {
			return
		}
	}
	row, err := mgr.UpdateRule(id, alerts.AlertRule{
		Name:            body.Name,
		EnvironmentID:   body.EnvironmentID,
		Source:          body.Source,
		NodeUUID:        strings.TrimSpace(body.NodeUUID),
		MatchType:       body.MatchType,
		MatchField:      body.MatchField,
		MatchValue:      body.MatchValue,
		StatusSeverity:  body.StatusSeverity,
		VulnMinSeverity: body.VulnMinSeverity,
		CooldownMinutes: body.CooldownMinutes,
		GroupBy:         body.GroupBy,
		DigestMinutes:   body.DigestMinutes,
		ChannelIDs:      alerts.EncodeChannelIDs(body.ChannelIDs),
		Enabled:         body.Enabled,
		Info:            body.Info,
	})
	if err != nil {
		respondAlertsErr(w, err)
		return
	}
	h.AuditLog.SettingsAction(user, fmt.Sprintf("updated alert rule %q (env %d)", row.Name, row.EnvironmentID), strings.Split(r.RemoteAddr, ":")[0])
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, toAlertRuleDTO(row))
}

// AlertRulesDeleteHandler — DELETE /api/v1/alerts/rules/{id}
//
// @Summary Delete an alert rule
// @Description Deletes an alert rule by ID. Deletion takes effect on the next alert reload.
// @Tags alerts
// @Produce json
// @Param id path int true "Rule ID"
// @Success 204 "No content"
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/rules/{id} [delete]
func (h *HandlersApi) AlertRulesDeleteHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	user, ok := h.requireAlertsWrite(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	id, err := parseAlertID(r, "id")
	if err != nil {
		apiErrorResponse(w, "invalid rule id", http.StatusBadRequest, err)
		return
	}
	if existing, err := mgr.GetRule(id); err == nil && !h.requireLogContentRuleAllowed(w, r, user, existing.Source, existing.EnvironmentID) {
		return
	}
	if err := mgr.DeleteRule(id); err != nil {
		respondAlertsErr(w, err)
		return
	}
	h.AuditLog.SettingsAction(user, fmt.Sprintf("deleted alert rule %d", id), strings.Split(r.RemoteAddr, ":")[0])
	w.WriteHeader(http.StatusNoContent)
}

// ─────────────────────────────── channels ───────────────────────────────

// AlertChannelsListHandler — GET /api/v1/alerts/channels?env={id}&reveal={0|1}
//
// @Summary List alert channels
// @Description Returns alert channel rows. Secrets are redacted unless reveal=1 is passed by a superuser.
// @Tags alerts
// @Produce json
// @Param env query int false "Environment ID; omit to list all"
// @Param reveal query int false "Pass 1 to include secret fields (superuser only)"
// @Success 200 {array} alertChannelDTO
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/channels [get]
func (h *HandlersApi) AlertChannelsListHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	user, ok := h.requireAlertsRead(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	envID, err := parseEnvFilter(r)
	if err != nil {
		apiErrorResponse(w, "invalid env filter", http.StatusBadRequest, err)
		return
	}
	rows, err := mgr.ListChannels(envID)
	if err != nil {
		apiErrorResponse(w, "error listing alert channels", http.StatusInternalServerError, err)
		return
	}
	reveal := h.canReveal(r, user)
	out := make([]alertChannelDTO, 0, len(rows))
	for _, row := range rows {
		out = append(out, toAlertChannelDTO(row, reveal))
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, out)
}

// AlertChannelsTypesHandler — GET /api/v1/alerts/channels/types
//
// @Summary List supported alert channel types
// @Description Returns the channel type registry: type, description, whether the config carries secrets, and which JSON keys hold them (for webhooks, url and secret).
// @Tags alerts
// @Produce json
// @Success 200 {array} types.AlertChannelTypeSpec
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/channels/types [get]
func (h *HandlersApi) AlertChannelsTypesHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	if _, ok := h.requireAlertsRead(w, r); !ok {
		return
	}
	specs := make([]types.AlertChannelTypeSpec, 0, len(alerts.ChannelRegistry))
	for _, typ := range alerts.SupportedChannelTypes() {
		spec := alerts.ChannelRegistry[typ]
		fields := make([]types.AlertFieldSpec, 0, len(spec.Fields))
		for _, f := range spec.Fields {
			fields = append(fields, types.AlertFieldSpec{
				Name:        f.Name,
				Label:       f.Label,
				Type:        f.Type,
				Required:    f.Required,
				Placeholder: f.Placeholder,
				Help:        f.Help,
				Default:     f.Default,
			})
		}
		specs = append(specs, types.AlertChannelTypeSpec{
			Type:         spec.Type,
			Description:  spec.Description,
			HasSecret:    spec.HasSecret,
			SecretFields: spec.SecretFields,
			Fields:       fields,
		})
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, specs)
}

// AlertChannelsGetHandler — GET /api/v1/alerts/channels/{id}?reveal={0|1}
//
// @Summary Get one alert channel
// @Description Returns a single alert channel by ID. Secrets are redacted unless reveal=1 is passed by a superuser.
// @Tags alerts
// @Produce json
// @Param id path int true "Channel ID"
// @Param reveal query int false "Pass 1 to include secret fields (superuser only)"
// @Success 200 {object} alertChannelDTO
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/channels/{id} [get]
func (h *HandlersApi) AlertChannelsGetHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	user, ok := h.requireAlertsRead(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	id, err := parseAlertID(r, "id")
	if err != nil {
		apiErrorResponse(w, "invalid channel id", http.StatusBadRequest, err)
		return
	}
	row, err := mgr.GetChannel(id)
	if err != nil {
		respondAlertsErr(w, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, toAlertChannelDTO(row, h.canReveal(r, user)))
}

// AlertChannelsCreateHandler — POST /api/v1/alerts/channels
//
// @Summary Create an alert channel
// @Description Creates a new notification channel. Config is validated against the channel type registry.
// @Tags alerts
// @Accept json
// @Produce json
// @Param request body types.AlertChannelCreateRequest true "Request body"
// @Success 201 {object} alertChannelDTO
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 409 {object} types.ApiErrorResponse "Conflict"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/channels [post]
func (h *HandlersApi) AlertChannelsCreateHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	user, ok := h.requireAlertsWrite(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	var body types.AlertChannelCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		apiErrorResponse(w, "error parsing request body", http.StatusBadRequest, err)
		return
	}
	row, err := mgr.CreateChannel(alerts.AlertChannel{
		Name:          body.Name,
		EnvironmentID: body.EnvironmentID,
		Type:          body.Type,
		Enabled:       body.Enabled,
		Config:        string(body.Config),
		Info:          body.Info,
	})
	if err != nil {
		respondAlertsErr(w, err)
		return
	}
	h.AuditLog.SettingsAction(user, fmt.Sprintf("created alert channel %q (type %s, env %d)", row.Name, row.Type, row.EnvironmentID), strings.Split(r.RemoteAddr, ":")[0])
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusCreated, toAlertChannelDTO(row, true))
}

// AlertChannelsTestHandler — POST /api/v1/alerts/channels/test
//
// Sends one synthetic notification through the posted config without
// storing it, so a channel can be verified from the editor before it is
// saved. No new capability: an admin could already save a channel and
// wait for it to fire — this just closes the feedback loop.
//
// @Summary Test an alert channel
// @Description Delivers a test notification through the posted channel config. Secrets left as "***" are merged from the stored channel named by id.
// @Tags alerts
// @Accept json
// @Produce json
// @Param request body types.AlertChannelTestRequest true "Request body"
// @Success 200 {object} types.ApiGenericResponse
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 502 {object} types.ApiErrorResponse "Delivery failed"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/channels/test [post]
func (h *HandlersApi) AlertChannelsTestHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	user, ok := h.requireAlertsWrite(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	var body types.AlertChannelTestRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		apiErrorResponse(w, "error parsing request body", http.StatusBadRequest, err)
		return
	}
	cfg := string(body.Config)
	// Editing an existing channel reads its secrets back as "***", so a
	// test of an untouched secret has to merge the stored value or it
	// would send the placeholder and fail for the wrong reason.
	if body.ID != 0 {
		// Merging stored secrets into a caller-supplied config could send them anywhere.
		if !h.requireChannelNotLogContent(w, r, mgr, user, body.ID) {
			return
		}
		prev, err := mgr.GetChannel(body.ID)
		if err != nil {
			respondAlertsErr(w, err)
			return
		}
		if body.Type == "" {
			body.Type = prev.Type
		}
		merged, err := alerts.MergeChannelSecrets(prev.Type, prev.Config, cfg)
		if err != nil {
			apiErrorResponse(w, "error merging channel secrets", http.StatusBadRequest, err)
			return
		}
		cfg = merged
	}
	h.AuditLog.SettingsAction(user, fmt.Sprintf("tested alert channel (type %s, id %d)", body.Type, body.ID), strings.Split(r.RemoteAddr, ":")[0])
	if err := alerts.TestSend(body.Type, cfg); err != nil {
		// A bad config is the operator's input; anything else is the
		// relay refusing us, which is not a 400 and not our 500.
		if errors.Is(err, alerts.ErrInvalidChannelType) || errors.Is(err, alerts.ErrInvalidChannelConfig) {
			respondAlertsErr(w, err)
			return
		}
		apiErrorResponse(w, err.Error(), http.StatusBadGateway, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, types.ApiGenericResponse{
		Message: fmt.Sprintf("Test notification sent through the %s channel", body.Type),
	})
}

// AlertChannelsUpdateHandler — PUT /api/v1/alerts/channels/{id}
//
// @Summary Update an alert channel
// @Description Replaces an existing channel's mutable fields. A secret field set to "***" is merged from the previously stored value.
// @Tags alerts
// @Accept json
// @Produce json
// @Param id path int true "Channel ID"
// @Param request body types.AlertChannelCreateRequest true "Request body"
// @Success 200 {object} alertChannelDTO
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/channels/{id} [put]
func (h *HandlersApi) AlertChannelsUpdateHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	user, ok := h.requireAlertsWrite(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	id, err := parseAlertID(r, "id")
	if err != nil {
		apiErrorResponse(w, "invalid channel id", http.StatusBadRequest, err)
		return
	}
	var body types.AlertChannelCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		apiErrorResponse(w, "error parsing request body", http.StatusBadRequest, err)
		return
	}
	if !h.requireChannelNotLogContent(w, r, mgr, user, id) {
		return
	}
	prev, err := mgr.GetChannel(id)
	if err != nil {
		respondAlertsErr(w, err)
		return
	}
	merged, err := alerts.MergeChannelSecrets(prev.Type, prev.Config, string(body.Config))
	if err != nil {
		apiErrorResponse(w, "error merging channel secrets", http.StatusBadRequest, err)
		return
	}
	row, err := mgr.UpdateChannel(id, alerts.AlertChannel{
		Name:          body.Name,
		EnvironmentID: body.EnvironmentID,
		Type:          body.Type,
		Enabled:       body.Enabled,
		Config:        merged,
		Info:          body.Info,
	})
	if err != nil {
		respondAlertsErr(w, err)
		return
	}
	h.AuditLog.SettingsAction(user, fmt.Sprintf("updated alert channel %q (type %s, env %d)", row.Name, row.Type, row.EnvironmentID), strings.Split(r.RemoteAddr, ":")[0])
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, toAlertChannelDTO(row, true))
}

// AlertChannelsDeleteHandler — DELETE /api/v1/alerts/channels/{id}
//
// @Summary Delete an alert channel
// @Description Deletes an alert channel by ID. Rules referencing it keep the dangling ID and the dispatcher skips it; deletion takes effect on the next alert reload.
// @Tags alerts
// @Produce json
// @Param id path int true "Channel ID"
// @Success 204 "No content"
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/channels/{id} [delete]
func (h *HandlersApi) AlertChannelsDeleteHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	user, ok := h.requireAlertsWrite(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	id, err := parseAlertID(r, "id")
	if err != nil {
		apiErrorResponse(w, "invalid channel id", http.StatusBadRequest, err)
		return
	}
	if !h.requireChannelNotLogContent(w, r, mgr, user, id) {
		return
	}
	if err := mgr.DeleteChannel(id); err != nil {
		respondAlertsErr(w, err)
		return
	}
	h.AuditLog.SettingsAction(user, fmt.Sprintf("deleted alert channel %d", id), strings.Split(r.RemoteAddr, ":")[0])
	w.WriteHeader(http.StatusNoContent)
}

// ─────────────────────────────── history + apply ───────────────────────────────

// AlertHistoryHandler — GET /api/v1/alerts/history?limit={n}
//
// @Summary Recent alert history
// @Description Returns the most recent dispatched alerts, newest first, capped at 500.
// @Tags alerts
// @Produce json
// @Param limit query int false "Maximum rows (default 100, max 500)"
// @Success 200 {array} alerts.AlertHistory
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/history [get]
func (h *HandlersApi) AlertHistoryHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	user, ok := h.requireAlertsRead(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	var rows []alerts.AlertHistory
	var err error
	if h.Users.HasRoleContext(r.Context(), user, users.RoleSuperuser) {
		rows, err = mgr.RecentHistory(limit)
	} else {
		// Fail closed: only rows of rules that still exist and are not
		// log-content (history has no source column; deleted or converted
		// rules may have carried log data).
		var ruleIDs []uint
		err = mgr.DB.Model(&alerts.AlertRule{}).Where("source NOT IN ?", logContentSources).Pluck("id", &ruleIDs).Error
		if err == nil {
			rows, err = mgr.RecentHistoryForRules(limit, ruleIDs)
		}
	}
	if err != nil {
		apiErrorResponse(w, "error listing alert history", http.StatusInternalServerError, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, rows)
}

// ────────────────────── silences / acknowledgements ──────────────────────

// alertSilenceDTO is the JSON shape returned to clients.
type alertSilenceDTO struct {
	ID        uint   `json:"id"`
	CreatedAt string `json:"created_at"`
	// TagID narrows the silence to nodes carrying the tag; 0 = no narrowing.
	// TagName is resolved at read time and empty for a deleted tag, so every
	// client can show the scope without a lookup of its own.
	EnvironmentID uint   `json:"environment_id"`
	RuleID        uint   `json:"rule_id"`
	TagID         uint   `json:"tag_id"`
	TagName       string `json:"tag_name,omitempty"`
	NodeUUID      string `json:"node_uuid,omitempty"`
	Entity        string `json:"entity,omitempty"`
	Owner         string `json:"owner"`
	Reason        string `json:"reason"`
	StartsAt      string `json:"starts_at"`
	EndsAt        string `json:"ends_at"`
	Active        bool   `json:"active"`
}

func toAlertSilenceDTO(s alerts.AlertSilence, names map[uint]string, now time.Time) alertSilenceDTO {
	return alertSilenceDTO{
		ID:            s.ID,
		CreatedAt:     s.CreatedAt.Format(time.RFC3339),
		EnvironmentID: s.EnvironmentID,
		RuleID:        s.RuleID,
		TagID:         s.TagID,
		TagName:       names[s.TagID],
		NodeUUID:      s.NodeUUID,
		Entity:        s.Entity,
		Owner:         s.Owner,
		Reason:        s.Reason,
		StartsAt:      s.StartsAt.Format(time.RFC3339),
		EndsAt:        s.EndsAt.Format(time.RFC3339),
		Active:        !now.Before(s.StartsAt) && now.Before(s.EndsAt),
	}
}

// alertAcknowledgementDTO is the JSON shape returned to clients.
type alertAcknowledgementDTO struct {
	ID            uint   `json:"id"`
	CreatedAt     string `json:"created_at"`
	EnvironmentID uint   `json:"environment_id"`
	RuleID        uint   `json:"rule_id"`
	NodeUUID      string `json:"node_uuid,omitempty"`
	Entity        string `json:"entity,omitempty"`
	Owner         string `json:"owner"`
	Note          string `json:"note,omitempty"`
	ExpiresAt     string `json:"expires_at"`
	Active        bool   `json:"active"`
}

func toAlertAcknowledgementDTO(a alerts.AlertAcknowledgement, now time.Time) alertAcknowledgementDTO {
	return alertAcknowledgementDTO{
		ID:            a.ID,
		CreatedAt:     a.CreatedAt.Format(time.RFC3339),
		EnvironmentID: a.EnvironmentID,
		RuleID:        a.RuleID,
		NodeUUID:      a.NodeUUID,
		Entity:        a.Entity,
		Owner:         a.Owner,
		Note:          a.Note,
		ExpiresAt:     a.ExpiresAt.Format(time.RFC3339),
		Active:        now.Before(a.ExpiresAt),
	}
}

// AlertSilencesListHandler — GET /api/v1/alerts/silences?env={id}
//
// @Summary List alert silences
// @Description Returns silence / maintenance-window rows, optionally filtered by environment.
// @Tags alerts
// @Produce json
// @Param env query int false "Environment ID; omit to list all"
// @Success 200 {array} alertSilenceDTO
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/silences [get]
func (h *HandlersApi) AlertSilencesListHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	if _, ok := h.requireAlertsRead(w, r); !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	envID, err := parseEnvFilter(r)
	if err != nil {
		apiErrorResponse(w, "invalid env filter", http.StatusBadRequest, err)
		return
	}
	rows, err := mgr.ListSilences(envID)
	if err != nil {
		apiErrorResponse(w, "error listing alert silences", http.StatusInternalServerError, err)
		return
	}
	names, err := mgr.TagNames(silenceTagIDs(rows))
	if err != nil {
		apiErrorResponse(w, "error resolving alert silence tags", http.StatusInternalServerError, err)
		return
	}
	now := time.Now().UTC()
	out := make([]alertSilenceDTO, 0, len(rows))
	for _, row := range rows {
		out = append(out, toAlertSilenceDTO(row, names, now))
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, out)
}

// silenceTagIDs returns the distinct tag IDs a set of silences is scoped by.
func silenceTagIDs(rows []alerts.AlertSilence) []uint {
	seen := make(map[uint]bool)
	var ids []uint
	for _, r := range rows {
		if r.TagID != 0 && !seen[r.TagID] {
			seen[r.TagID] = true
			ids = append(ids, r.TagID)
		}
	}
	return ids
}

// AlertSilenceGetHandler — GET /api/v1/alerts/silences/{id}
//
// @Summary Get one alert silence
// @Tags alerts
// @Produce json
// @Param id path int true "Silence ID"
// @Success 200 {object} alertSilenceDTO
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/silences/{id} [get]
func (h *HandlersApi) AlertSilenceGetHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	if _, ok := h.requireAlertsRead(w, r); !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	id, err := parseAlertID(r, "id")
	if err != nil {
		apiErrorResponse(w, "invalid silence id", http.StatusBadRequest, err)
		return
	}
	row, err := mgr.GetSilence(id)
	if err != nil {
		respondAlertsErr(w, err)
		return
	}
	names, err := mgr.TagNames(silenceTagIDs([]alerts.AlertSilence{row}))
	if err != nil {
		apiErrorResponse(w, "error resolving alert silence tags", http.StatusInternalServerError, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, toAlertSilenceDTO(row, names, time.Now().UTC()))
}

// AlertSilencesCreateHandler — POST /api/v1/alerts/silences
//
// @Summary Create an alert silence or maintenance window
// @Description Creates a time-bounded suppression. environment_id=0 and rule_id=0 widen it to everything; node_uuid/entity narrow it further.
// @Tags alerts
// @Accept json
// @Produce json
// @Param request body types.AlertSilenceCreateRequest true "Request body"
// @Success 201 {object} alertSilenceDTO
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/silences [post]
func (h *HandlersApi) AlertSilencesCreateHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	user, ok := h.requireAlertsWrite(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	var body types.AlertSilenceCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		apiErrorResponse(w, "error parsing request body", http.StatusBadRequest, err)
		return
	}
	endsAt, err := parseAlertTime("ends_at", body.EndsAt)
	if err != nil {
		apiErrorResponse(w, err.Error(), http.StatusBadRequest, err)
		return
	}
	var startsAt time.Time
	if body.StartsAt != "" {
		startsAt, err = parseAlertTime("starts_at", body.StartsAt)
		if err != nil {
			apiErrorResponse(w, err.Error(), http.StatusBadRequest, err)
			return
		}
	}
	owner := strings.TrimSpace(body.Owner)
	if owner == "" {
		owner = user
	}
	row, err := mgr.CreateSilence(alerts.AlertSilence{
		EnvironmentID: body.EnvironmentID,
		RuleID:        body.RuleID,
		TagID:         body.TagID,
		NodeUUID:      strings.TrimSpace(body.NodeUUID),
		Entity:        strings.TrimSpace(body.Entity),
		Owner:         owner,
		Reason:        body.Reason,
		StartsAt:      startsAt,
		EndsAt:        endsAt,
	})
	if err != nil {
		respondAlertsErr(w, err)
		return
	}
	// The row is stored; a failed name lookup must not turn its creation
	// into an error response, so the tag is reported by ID alone.
	names, err := mgr.TagNames(silenceTagIDs([]alerts.AlertSilence{row}))
	if err != nil {
		log.Warn().Err(err).Msg("resolving alert silence tag name failed")
		names = map[uint]string{}
	}
	h.AuditLog.SettingsAction(user, fmt.Sprintf("created alert silence %d (env %d, rule %d)", row.ID, row.EnvironmentID, row.RuleID), strings.Split(r.RemoteAddr, ":")[0])
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusCreated, toAlertSilenceDTO(row, names, time.Now().UTC()))
}

// AlertSilencesDeleteHandler — DELETE /api/v1/alerts/silences/{id}
//
// @Summary Revoke an alert silence
// @Description Soft-deletes the silence, keeping the row for audit.
// @Tags alerts
// @Produce json
// @Param id path int true "Silence ID"
// @Success 200 {object} types.ApiGenericResponse
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/silences/{id} [delete]
func (h *HandlersApi) AlertSilencesDeleteHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	user, ok := h.requireAlertsWrite(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	id, err := parseAlertID(r, "id")
	if err != nil {
		apiErrorResponse(w, "invalid silence id", http.StatusBadRequest, err)
		return
	}
	if err := mgr.DeleteSilence(id); err != nil {
		respondAlertsErr(w, err)
		return
	}
	h.AuditLog.SettingsAction(user, fmt.Sprintf("revoked alert silence %d", id), strings.Split(r.RemoteAddr, ":")[0])
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, types.ApiGenericResponse{Message: "Silence revoked"})
}

// AlertAcknowledgementsListHandler — GET /api/v1/alerts/acknowledgements?env={id}
//
// @Summary List alert acknowledgements
// @Tags alerts
// @Produce json
// @Param env query int false "Environment ID; omit to list all"
// @Success 200 {array} alertAcknowledgementDTO
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/acknowledgements [get]
func (h *HandlersApi) AlertAcknowledgementsListHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	if _, ok := h.requireAlertsRead(w, r); !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	envID, err := parseEnvFilter(r)
	if err != nil {
		apiErrorResponse(w, "invalid env filter", http.StatusBadRequest, err)
		return
	}
	rows, err := mgr.ListAcknowledgements(envID)
	if err != nil {
		apiErrorResponse(w, "error listing alert acknowledgements", http.StatusInternalServerError, err)
		return
	}
	now := time.Now().UTC()
	out := make([]alertAcknowledgementDTO, 0, len(rows))
	for _, row := range rows {
		out = append(out, toAlertAcknowledgementDTO(row, now))
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, out)
}

// AlertAcknowledgementGetHandler — GET /api/v1/alerts/acknowledgements/{id}
//
// @Summary Get one alert acknowledgement
// @Tags alerts
// @Produce json
// @Param id path int true "Acknowledgement ID"
// @Success 200 {object} alertAcknowledgementDTO
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/acknowledgements/{id} [get]
func (h *HandlersApi) AlertAcknowledgementGetHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	if _, ok := h.requireAlertsRead(w, r); !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	id, err := parseAlertID(r, "id")
	if err != nil {
		apiErrorResponse(w, "invalid acknowledgement id", http.StatusBadRequest, err)
		return
	}
	row, err := mgr.GetAcknowledgement(id)
	if err != nil {
		respondAlertsErr(w, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, toAlertAcknowledgementDTO(row, time.Now().UTC()))
}

// AlertAcknowledgementsCreateHandler — POST /api/v1/alerts/acknowledgements
//
// @Summary Acknowledge an alert
// @Description Records operator ownership of one rule (optionally narrowed by node/entity) and suppresses repeat notifications until expires_at.
// @Tags alerts
// @Accept json
// @Produce json
// @Param request body types.AlertAcknowledgementCreateRequest true "Request body"
// @Success 201 {object} alertAcknowledgementDTO
// @Failure 400 {object} types.ApiErrorResponse "Bad request"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/acknowledgements [post]
func (h *HandlersApi) AlertAcknowledgementsCreateHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	user, ok := h.requireAlertsWrite(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	var body types.AlertAcknowledgementCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		apiErrorResponse(w, "error parsing request body", http.StatusBadRequest, err)
		return
	}
	expiresAt, err := parseAlertTime("expires_at", body.ExpiresAt)
	if err != nil {
		apiErrorResponse(w, err.Error(), http.StatusBadRequest, err)
		return
	}
	row, err := mgr.CreateAcknowledgement(alerts.AlertAcknowledgement{
		EnvironmentID: body.EnvironmentID,
		RuleID:        body.RuleID,
		NodeUUID:      strings.TrimSpace(body.NodeUUID),
		Entity:        strings.TrimSpace(body.Entity),
		Owner:         user,
		Note:          body.Note,
		ExpiresAt:     expiresAt,
	})
	if err != nil {
		respondAlertsErr(w, err)
		return
	}
	h.AuditLog.SettingsAction(user, fmt.Sprintf("acknowledged alert rule %d (env %d, ack %d)", row.RuleID, row.EnvironmentID, row.ID), strings.Split(r.RemoteAddr, ":")[0])
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusCreated, toAlertAcknowledgementDTO(row, time.Now().UTC()))
}

// AlertAcknowledgementsDeleteHandler — DELETE /api/v1/alerts/acknowledgements/{id}
//
// @Summary Clear an alert acknowledgement
// @Description Soft-deletes the acknowledgement, keeping the row for audit.
// @Tags alerts
// @Produce json
// @Param id path int true "Acknowledgement ID"
// @Success 200 {object} types.ApiGenericResponse
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 404 {object} types.ApiErrorResponse "Not found"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/acknowledgements/{id} [delete]
func (h *HandlersApi) AlertAcknowledgementsDeleteHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	user, ok := h.requireAlertsWrite(w, r)
	if !ok {
		return
	}
	mgr, ok := h.alertsMgr(w)
	if !ok {
		return
	}
	id, err := parseAlertID(r, "id")
	if err != nil {
		apiErrorResponse(w, "invalid acknowledgement id", http.StatusBadRequest, err)
		return
	}
	if err := mgr.DeleteAcknowledgement(id); err != nil {
		respondAlertsErr(w, err)
		return
	}
	h.AuditLog.SettingsAction(user, fmt.Sprintf("cleared alert acknowledgement %d", id), strings.Split(r.RemoteAddr, ":")[0])
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, types.ApiGenericResponse{Message: "Acknowledgement cleared"})
}

// AlertsApplyHandler — POST /api/v1/alerts/apply
//
// @Summary Apply alert changes (hot reload)
// @Description Queues a reload-alerts service command for osctrl-tls. The TLS process reloads its alert rule snapshot and resets the channel sender cache without restarting. The snapshot swap is atomic; in-flight matches finish against the old ruleset.
// @Tags alerts
// @Produce json
// @Success 202 {object} types.ServiceConfigApplyResponse "Reload requested"
// @Failure 401 {object} types.ApiErrorResponse "Unauthorized"
// @Failure 403 {object} types.ApiErrorResponse "Forbidden"
// @Failure 503 {object} types.ApiErrorResponse "Alerts disabled or service commands unavailable"
// @Security ApiKeyAuth
// @Router /api/v1/alerts/apply [post]
func (h *HandlersApi) AlertsApplyHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	user, ok := h.requireAlertsWrite(w, r)
	if !ok {
		return
	}
	if h.Alerts == nil {
		apiErrorResponse(w, "alerts not enabled", http.StatusServiceUnavailable, nil)
		return
	}
	if h.ServiceCommands == nil {
		apiErrorResponse(w, "service commands not available", http.StatusServiceUnavailable, nil)
		return
	}
	cmd, err := h.ServiceCommands.Request(config.ServiceTLS, servicecommands.ActionReloadAlerts, user, strings.Split(r.RemoteAddr, ":")[0], alertsCommandTTL)
	if err != nil {
		apiErrorResponse(w, "error requesting tls alerts reload", http.StatusInternalServerError, err)
		return
	}
	h.AuditLog.SettingsAction(user, fmt.Sprintf("apply alerts reload command %s", cmd.CommandID), strings.Split(r.RemoteAddr, ":")[0])
	log.Info().Str("command", cmd.CommandID).Msgf("TLS alerts reload requested by %s", user)
	resp := serviceCommandResponse(cmd)
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusAccepted, types.ServiceConfigApplyResponse{
		Service: config.ServiceTLS,
		Message: "Reload requested. osctrl-tls will reload its alert rule snapshot and channel sender cache after consuming the service command.",
		Command: &resp,
	})
}

// ─────────────────────────────── helpers ───────────────────────────────

func parseAlertID(r *http.Request, name string) (uint, error) {
	v := r.PathValue(name)
	if v == "" {
		return 0, fmt.Errorf("missing %s", name)
	}
	n, err := strconv.ParseUint(v, 10, strconv.IntSize)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %w", name, err)
	}
	return uint(n), nil
}

// parseAlertTime decodes an RFC3339 timestamp from a request body.
func parseAlertTime(field, raw string) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, fmt.Errorf("%s is required", field)
	}
	t, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid %s: must be RFC3339", field)
	}
	return t.UTC(), nil
}

// featureRuleAllowed refuses vulnerability and drift rules on a deployment
// without that feature: such a rule could never fire.
func (h *HandlersApi) featureRuleAllowed(w http.ResponseWriter, source string) bool {
	switch {
	case source == alerts.SourceVulnFinding && h.Vulns == nil:
		apiErrorResponse(w, "vulnerability monitoring is not enabled (--vuln-enabled)", http.StatusBadRequest, nil)
		return false
	case source == alerts.SourceBaselineDrift && h.Baselines == nil:
		apiErrorResponse(w, "baselines are not enabled (--baseline-enabled)", http.StatusBadRequest, nil)
		return false
	}
	return true
}

func respondAlertsErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, alerts.ErrRuleNotFound), errors.Is(err, alerts.ErrChannelNotFound),
		errors.Is(err, alerts.ErrSilenceNotFound), errors.Is(err, alerts.ErrAcknowledgementNotFound):
		apiErrorResponse(w, "not found", http.StatusNotFound, err)
	case errors.Is(err, alerts.ErrRuleExists), errors.Is(err, alerts.ErrChannelExists):
		apiErrorResponse(w, "already exists", http.StatusConflict, err)
	// Echo the reason: "invalid value" told the operator nothing about
	// which field the registry rejected, or why a channel test refused to
	// build. These endpoints are admin-only.
	case errors.Is(err, alerts.ErrInvalidSource), errors.Is(err, alerts.ErrInvalidChannelType), errors.Is(err, alerts.ErrInvalidChannelConfig),
		errors.Is(err, alerts.ErrInvalidSilence), errors.Is(err, alerts.ErrInvalidAcknowledgement):
		apiErrorResponse(w, err.Error(), http.StatusBadRequest, err)
	// Rule validation failures are operator input, not server faults —
	// they used to fall through to the 500 below, which told the SPA
	// nothing and read as an outage.
	case errors.Is(err, alerts.ErrInvalidRule):
		apiErrorResponse(w, err.Error(), http.StatusBadRequest, err)
	case errors.Is(err, alerts.ErrTooManyRules):
		apiErrorResponse(w, err.Error(), http.StatusBadRequest, err)
	case errors.Is(err, gorm.ErrRecordNotFound):
		apiErrorResponse(w, "not found", http.StatusNotFound, err)
	default:
		// apiErrorResponse only logs at debug level, so a genuine 500
		// here was invisible in a normally-configured deployment.
		log.Error().Err(err).Msg("alerts request failed")
		apiErrorResponse(w, "error", http.StatusInternalServerError, err)
	}
}
