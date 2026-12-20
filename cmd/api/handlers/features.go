package handlers

import (
	"net/http"

	"github.com/jmpsec/osctrl/pkg/events"
	"github.com/jmpsec/osctrl/pkg/utils"
)

// FeaturesResponse advertises server-side feature switches consumed by the SPA.
type FeaturesResponse struct {
	Posture     bool     `json:"posture"`
	Events      bool     `json:"events"`
	EventTopics []string `json:"event_topics"`
	// ServiceConfig gates the whole Service Config section in the SPA. When
	// false the /api/v1/service-config routes are not registered at all.
	ServiceConfig bool `json:"service_config"`
	// LogSinks gates the Log Sinks section in the SPA. Tied to the same
	// flag as ServiceConfig — the log_sinks routes are registered
	// alongside the service-config routes.
	LogSinks      bool `json:"log_sinks"`
	AuthProviders bool `json:"auth_providers"`
	// Alerts gates the Alerts section in the SPA. Tied to
	// --alerts-enabled — when false the /api/v1/alerts routes are not
	// registered and the alert tables are not created.
	Alerts       bool `json:"alerts"`
	Accelerated  bool `json:"accelerated"`
	Console      bool `json:"console"`
	FileExplorer bool `json:"file_explorer"`
	// Health gates the Health section in the SPA. Tied to --health-enabled —
	// when false the /api/v1/health routes are not registered.
	Health bool `json:"health"`
	// Vulnerabilities gates the vulnerability pages in the SPA. Tied to
	// --vuln-enabled — when false the /api/v1/vulnerabilities routes are
	// not registered and the vulnerability tables are not created.
	Vulnerabilities bool `json:"vulnerabilities"`
	// Baselines gates the baseline drift pages in the SPA. Tied to
	// --baseline-enabled — when false the /api/v1/baselines routes are not
	// registered and the baseline tables are not created.
	Baselines bool `json:"baselines"`
	// Santa gates the Santa pages in the SPA. Tied to --santa-enabled.
	Santa bool `json:"santa"`
	// Osctrld is true when osctrl-tls runs with --enable-osctrld. Read from
	// the service config row osctrl-tls maintains in the shared database.
	Osctrld bool `json:"osctrld"`
}

// FeaturesHandler — GET /api/v1/features.
// @Summary Get enabled API features
// @Tags Features
// @Produce json
// @Success 200 {object} FeaturesResponse
// @Failure 401 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/features [get]
func (h *HandlersApi) FeaturesHandler(w http.ResponseWriter, r *http.Request) {
	if h.DebugHTTPConfig != nil && h.DebugHTTPConfig.EnableHTTP {
		utils.DebugHTTPDump(h.DebugHTTP, r, false)
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, FeaturesResponse{
		Posture:         h.PostureEnabled,
		Events:          h.Events != nil,
		EventTopics:     h.eventTopics(),
		ServiceConfig:   h.ServiceConfigEnabled,
		LogSinks:        h.LogSinksEnabled,
		AuthProviders:   h.AuthProvidersEnabled,
		Alerts:          h.Alerts != nil,
		Accelerated:     h.OsqueryValues.Accelerated,
		Console:         h.OsqueryValues.Query && h.OsqueryValues.Console,
		FileExplorer:    h.OsqueryValues.Query && h.OsqueryValues.FileExplorer,
		Health:          h.Health != nil,
		Vulnerabilities: h.Vulns != nil,
		Santa:           h.Santa != nil,
		Baselines:       h.Baselines != nil,
		Osctrld:         h.ServiceConfig.OsctrldEnabled(),
	})
}

func (h *HandlersApi) eventTopics() []string {
	if h.Events == nil {
		return []string{}
	}
	topics := []string{events.Queries, events.Carves, events.Fleet}
	if h.OsqueryValues.Query && h.OsqueryValues.Console {
		topics = append(topics, events.Console)
	}
	if h.OsqueryValues.Query && h.OsqueryValues.FileExplorer {
		topics = append(topics, events.FileExplorer)
	}
	if h.Alerts != nil {
		topics = append(topics, events.Alerts)
	}
	if h.ServiceCommands != nil {
		topics = append(topics, events.ServiceCommands)
	}
	return topics
}
