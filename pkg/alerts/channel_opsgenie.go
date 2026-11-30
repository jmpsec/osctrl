package alerts

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

const opsgenieDefaultEndpoint = "https://api.opsgenie.com/v2/alerts"

// OpsgenieConfig is the typed JSON config for Opsgenie alerts.
type OpsgenieConfig struct {
	APIKey              string `json:"apiKey"`
	Endpoint            string `json:"endpoint"`
	Priority            string `json:"priority"`
	TimeoutSeconds      int    `json:"timeoutSeconds"`
	InsecureSkipVerify  bool   `json:"insecureSkipVerify"`
	AllowPrivateTargets bool   `json:"allowPrivateTargets"`
}

type opsgenieSender struct {
	cfg    OpsgenieConfig
	client *http.Client
}

func buildOpsgenie(cfg OpsgenieConfig) (ChannelSender, error) {
	if cfg.APIKey == "" {
		return nil, fmt.Errorf("opsgenie api key is required")
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = opsgenieDefaultEndpoint
	}
	if _, err := validateHTTPTarget(cfg.Endpoint, cfg.AllowPrivateTargets); err != nil {
		return nil, fmt.Errorf("opsgenie %w", err)
	}
	cfg.Priority = strings.ToUpper(strings.TrimSpace(cfg.Priority))
	if cfg.Priority == "" {
		cfg.Priority = "P3"
	}
	if len(cfg.Priority) != 2 || cfg.Priority[0] != 'P' || cfg.Priority[1] < '1' || cfg.Priority[1] > '5' {
		return nil, fmt.Errorf("opsgenie priority must be P1..P5")
	}
	return &opsgenieSender{
		cfg:    cfg,
		client: newChannelHTTPClient(cfg.TimeoutSeconds, cfg.InsecureSkipVerify),
	}, nil
}

func (s *opsgenieSender) Name() string { return ChannelOpsgenie }

func (s *opsgenieSender) Send(h Hit) error {
	endpoint := s.cfg.Endpoint
	if strings.Contains(endpoint, "?") {
		endpoint += "&identifierType=alias"
	} else {
		endpoint += "?identifierType=alias"
	}
	alias := fmt.Sprintf("osctrl-%d-%s", h.RuleID, h.Entity)
	payload := map[string]any{
		"message":     fmt.Sprintf("%s: %s", h.RuleName, h.Detail),
		"description": h.Detail,
		"alias":       alias,
		"priority":    s.cfg.Priority,
		"details": map[string]string{
			"environment": h.Environment,
			"entity":      h.Entity,
			"node":        h.NodeUUID,
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return postJSONWithRetry(s.client, endpoint, body, map[string]string{
		"Authorization": "GenieKey " + s.cfg.APIKey,
	})
}
