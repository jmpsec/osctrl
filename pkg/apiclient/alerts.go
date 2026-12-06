package apiclient

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"time"

	"github.com/jmpsec/osctrl/pkg/alerts"
)

// api-alerts.go — REST wrappers for the alerts management API.
//
// Routes:
//   GET    /api/v1/alerts/rules[?env={id}]
//   GET    /api/v1/alerts/rules/{id}
//   POST   /api/v1/alerts/rules
//   PUT    /api/v1/alerts/rules/{id}
//   DELETE /api/v1/alerts/rules/{id}
//   GET    /api/v1/alerts/channels[?env={id}&reveal={0|1}]
//   GET    /api/v1/alerts/channels/types
//   GET    /api/v1/alerts/channels/{id}
//   POST   /api/v1/alerts/channels
//   PUT    /api/v1/alerts/channels/{id}
//   DELETE /api/v1/alerts/channels/{id}
//   GET    /api/v1/alerts/history[?limit={n}]
//   GET    /api/v1/alerts/silences[?env={id}]
//   POST   /api/v1/alerts/silences
//   DELETE /api/v1/alerts/silences/{id}
//   GET    /api/v1/alerts/acknowledgements[?env={id}]
//   POST   /api/v1/alerts/acknowledgements
//   DELETE /api/v1/alerts/acknowledgements/{id}
//   POST   /api/v1/alerts/apply

// AlertRuleJSON mirrors the API DTO.
type AlertRuleJSON struct {
	ID              uint   `json:"id"`
	Name            string `json:"name"`
	EnvironmentID   uint   `json:"environment_id"`
	Source          string `json:"source"`
	MatchType       string `json:"match_type"`
	MatchField      string `json:"match_field"`
	MatchValue      string `json:"match_value"`
	NodeUUID        string `json:"node_uuid"`
	StatusSeverity  string `json:"status_severity"`
	VulnMinSeverity string `json:"vuln_min_severity"`
	CooldownMinutes int    `json:"cooldown_minutes"`
	GroupBy         string `json:"group_by"`
	DigestMinutes   int    `json:"digest_minutes"`
	ChannelIDs      []uint `json:"channel_ids"`
	Enabled         bool   `json:"enabled"`
	Info            string `json:"info"`
}

// AlertChannelJSON mirrors the API DTO (config decoded).
type AlertChannelJSON struct {
	ID            uint            `json:"id"`
	Name          string          `json:"name"`
	EnvironmentID uint            `json:"environment_id"`
	Type          string          `json:"type"`
	Enabled       bool            `json:"enabled"`
	Config        json.RawMessage `json:"config"`
	Info          string          `json:"info"`
}

// GetAlertRules lists alert rules, optionally only those of one environment.
func (api *OsctrlAPI) GetAlertRules(envID *uint) ([]AlertRuleJSON, error) {
	var rules []AlertRuleJSON
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, "/alerts", "rules"))
	if envID != nil {
		reqURL += "?env=" + strconv.FormatUint(uint64(*envID), 10)
	}
	raw, err := api.GetGeneric(reqURL, nil)
	if err != nil {
		return rules, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	if err := json.Unmarshal(raw, &rules); err != nil {
		return rules, fmt.Errorf("can not parse body - %w", err)
	}
	return rules, nil
}

// CreateAlertRule creates an alert rule.
func (api *OsctrlAPI) CreateAlertRule(rule alerts.AlertRule) error {
	body := struct {
		Name            string `json:"name"`
		EnvironmentID   uint   `json:"environment_id"`
		Source          string `json:"source"`
		NodeUUID        string `json:"node_uuid,omitempty"`
		MatchType       string `json:"match_type"`
		MatchField      string `json:"match_field,omitempty"`
		MatchValue      string `json:"match_value"`
		StatusSeverity  string `json:"status_severity,omitempty"`
		VulnMinSeverity string `json:"vuln_min_severity,omitempty"`
		CooldownMinutes int    `json:"cooldown_minutes,omitempty"`
		GroupBy         string `json:"group_by,omitempty"`
		DigestMinutes   int    `json:"digest_minutes,omitempty"`
		ChannelIDs      []uint `json:"channel_ids,omitempty"`
		Enabled         bool   `json:"enabled"`
		Info            string `json:"info,omitempty"`
	}{
		Name: rule.Name, EnvironmentID: rule.EnvironmentID, Source: rule.Source,
		NodeUUID: rule.NodeUUID, VulnMinSeverity: rule.VulnMinSeverity,
		MatchType: rule.MatchType, MatchField: rule.MatchField, MatchValue: rule.MatchValue,
		StatusSeverity: rule.StatusSeverity, CooldownMinutes: rule.CooldownMinutes,
		GroupBy: rule.GroupBy, DigestMinutes: rule.DigestMinutes,
		ChannelIDs: alerts.DecodeChannelIDsOrEmpty(rule.ChannelIDs), Enabled: rule.Enabled, Info: rule.Info,
	}
	jsonMessage, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("error marshaling data - %w", err)
	}
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, "/alerts", "rules"))
	raw, err := api.PostGeneric(reqURL, bytes.NewReader(jsonMessage))
	if err != nil {
		return fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	return nil
}

// DeleteAlertRule removes an alert rule by ID.
func (api *OsctrlAPI) DeleteAlertRule(id uint) error {
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, "/alerts", "rules", strconv.FormatUint(uint64(id), 10)))
	raw, err := api.ReqGeneric("DELETE", reqURL, nil)
	if err != nil {
		return fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	return nil
}

// GetAlertChannels lists alert channels.
func (api *OsctrlAPI) GetAlertChannels() ([]AlertChannelJSON, error) {
	var channels []AlertChannelJSON
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, "/alerts", "channels"))
	raw, err := api.GetGeneric(reqURL, nil)
	if err != nil {
		return channels, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	if err := json.Unmarshal(raw, &channels); err != nil {
		return channels, fmt.Errorf("can not parse body - %w", err)
	}
	return channels, nil
}

// CreateAlertChannel creates a notification channel.
func (api *OsctrlAPI) CreateAlertChannel(name, typ, configJSON, info string, envID uint, enabled bool) error {
	body := struct {
		Name          string          `json:"name"`
		EnvironmentID uint            `json:"environment_id"`
		Type          string          `json:"type"`
		Enabled       bool            `json:"enabled"`
		Config        json.RawMessage `json:"config"`
		Info          string          `json:"info"`
	}{
		Name: name, EnvironmentID: envID, Type: typ, Enabled: enabled, Info: info,
		Config: json.RawMessage(configJSON),
	}
	jsonMessage, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("error marshaling data - %w", err)
	}
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, "/alerts", "channels"))
	raw, err := api.PostGeneric(reqURL, bytes.NewReader(jsonMessage))
	if err != nil {
		return fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	return nil
}

// DeleteAlertChannel removes a channel by ID.
func (api *OsctrlAPI) DeleteAlertChannel(id uint) error {
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, "/alerts", "channels", strconv.FormatUint(uint64(id), 10)))
	raw, err := api.ReqGeneric("DELETE", reqURL, nil)
	if err != nil {
		return fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	return nil
}

// ApplyAlerts queues the reload-alerts service command for osctrl-tls.
func (api *OsctrlAPI) ApplyAlerts() error {
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, "/alerts", "apply"))
	raw, err := api.PostGeneric(reqURL, nil)
	if err != nil {
		return fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	return nil
}

// AlertSilenceJSON mirrors the API DTO. Timestamps are RFC3339, as the API
// formats them; Active is the server's "starts_at <= now < ends_at". TagName
// is resolved by the server and empty for a deleted tag.
type AlertSilenceJSON struct {
	ID            uint   `json:"id"`
	CreatedAt     string `json:"created_at"`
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

// AlertAcknowledgementJSON mirrors the API DTO.
type AlertAcknowledgementJSON struct {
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

// alertTimeJSON renders a suppression timestamp the way the API does.
func alertTimeJSON(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// GetAlertSilences lists silences, optionally only those of one environment.
func (api *OsctrlAPI) GetAlertSilences(envID *uint) ([]AlertSilenceJSON, error) {
	var silences []AlertSilenceJSON
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, "/alerts", "silences"))
	if envID != nil {
		reqURL += "?env=" + strconv.FormatUint(uint64(*envID), 10)
	}
	raw, err := api.GetGeneric(reqURL, nil)
	if err != nil {
		return silences, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	if err := json.Unmarshal(raw, &silences); err != nil {
		return silences, fmt.Errorf("can not parse body - %w", err)
	}
	return silences, nil
}

// CreateAlertSilence creates a silence or maintenance window and returns the
// stored row, as the API replies to a successful creation. A zero StartsAt
// starts it now; the server defaults a blank Owner to the authenticated
// user.
func (api *OsctrlAPI) CreateAlertSilence(s alerts.AlertSilence) (AlertSilenceJSON, error) {
	var created AlertSilenceJSON
	body := struct {
		EnvironmentID uint   `json:"environment_id"`
		RuleID        uint   `json:"rule_id"`
		TagID         uint   `json:"tag_id,omitempty"`
		NodeUUID      string `json:"node_uuid,omitempty"`
		Entity        string `json:"entity,omitempty"`
		Owner         string `json:"owner,omitempty"`
		Reason        string `json:"reason"`
		StartsAt      string `json:"starts_at,omitempty"`
		EndsAt        string `json:"ends_at"`
	}{
		EnvironmentID: s.EnvironmentID, RuleID: s.RuleID,
		TagID: s.TagID, NodeUUID: s.NodeUUID, Entity: s.Entity, Owner: s.Owner, Reason: s.Reason,
		EndsAt: alertTimeJSON(s.EndsAt),
	}
	if !s.StartsAt.IsZero() {
		body.StartsAt = alertTimeJSON(s.StartsAt)
	}
	jsonMessage, err := json.Marshal(body)
	if err != nil {
		return created, fmt.Errorf("error marshaling data - %w", err)
	}
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, "/alerts", "silences"))
	raw, err := api.PostGeneric(reqURL, bytes.NewReader(jsonMessage))
	if err != nil {
		return created, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		return created, fmt.Errorf("can not parse body - %w", err)
	}
	return created, nil
}

// DeleteAlertSilence revokes a silence by ID. The API soft-deletes it.
func (api *OsctrlAPI) DeleteAlertSilence(id uint) error {
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, "/alerts", "silences", strconv.FormatUint(uint64(id), 10)))
	raw, err := api.ReqGeneric("DELETE", reqURL, nil)
	if err != nil {
		return fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	return nil
}

// GetAlertAcknowledgements lists acknowledgements, optionally only those
// of one environment.
func (api *OsctrlAPI) GetAlertAcknowledgements(envID *uint) ([]AlertAcknowledgementJSON, error) {
	var acks []AlertAcknowledgementJSON
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, "/alerts", "acknowledgements"))
	if envID != nil {
		reqURL += "?env=" + strconv.FormatUint(uint64(*envID), 10)
	}
	raw, err := api.GetGeneric(reqURL, nil)
	if err != nil {
		return acks, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	if err := json.Unmarshal(raw, &acks); err != nil {
		return acks, fmt.Errorf("can not parse body - %w", err)
	}
	return acks, nil
}

// CreateAlertAcknowledgement acknowledges one rule and returns the stored
// row. The server records the authenticated user as the owner.
func (api *OsctrlAPI) CreateAlertAcknowledgement(a alerts.AlertAcknowledgement) (AlertAcknowledgementJSON, error) {
	var created AlertAcknowledgementJSON
	body := struct {
		EnvironmentID uint   `json:"environment_id"`
		RuleID        uint   `json:"rule_id"`
		NodeUUID      string `json:"node_uuid,omitempty"`
		Entity        string `json:"entity,omitempty"`
		Note          string `json:"note,omitempty"`
		ExpiresAt     string `json:"expires_at"`
	}{
		EnvironmentID: a.EnvironmentID, RuleID: a.RuleID,
		NodeUUID: a.NodeUUID, Entity: a.Entity, Note: a.Note,
		ExpiresAt: alertTimeJSON(a.ExpiresAt),
	}
	jsonMessage, err := json.Marshal(body)
	if err != nil {
		return created, fmt.Errorf("error marshaling data - %w", err)
	}
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, "/alerts", "acknowledgements"))
	raw, err := api.PostGeneric(reqURL, bytes.NewReader(jsonMessage))
	if err != nil {
		return created, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		return created, fmt.Errorf("can not parse body - %w", err)
	}
	return created, nil
}

// DeleteAlertAcknowledgement clears an acknowledgement by ID. The API
// soft-deletes it.
func (api *OsctrlAPI) DeleteAlertAcknowledgement(id uint) error {
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, "/alerts", "acknowledgements", strconv.FormatUint(uint64(id), 10)))
	raw, err := api.ReqGeneric("DELETE", reqURL, nil)
	if err != nil {
		return fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	return nil
}
