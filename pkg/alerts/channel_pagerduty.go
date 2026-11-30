package alerts

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

const (
	pagerDutyDefaultEndpoint = "https://events.pagerduty.com/v2/enqueue"
	pagerDutySeverities      = "critical,error,warning,info"
)

// PagerDutyConfig is the typed JSON config for PagerDuty Events API v2.
type PagerDutyConfig struct {
	RoutingKey          string `json:"routingKey"`
	Endpoint            string `json:"endpoint"`
	Severity            string `json:"severity"`
	TimeoutSeconds      int    `json:"timeoutSeconds"`
	InsecureSkipVerify  bool   `json:"insecureSkipVerify"`
	AllowPrivateTargets bool   `json:"allowPrivateTargets"`
}

type pagerDutySender struct {
	cfg    PagerDutyConfig
	client *http.Client
}

func buildPagerDuty(cfg PagerDutyConfig) (ChannelSender, error) {
	if cfg.RoutingKey == "" {
		return nil, fmt.Errorf("pagerduty routing key is required")
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = pagerDutyDefaultEndpoint
	}
	if _, err := validateHTTPTarget(cfg.Endpoint, cfg.AllowPrivateTargets); err != nil {
		return nil, fmt.Errorf("pagerduty %w", err)
	}
	cfg.Severity = strings.ToLower(strings.TrimSpace(cfg.Severity))
	if cfg.Severity == "" {
		cfg.Severity = "error"
	}
	switch cfg.Severity {
	case "critical", "error", "warning", "info":
	default:
		return nil, fmt.Errorf("pagerduty severity must be one of %s", pagerDutySeverities)
	}
	return &pagerDutySender{
		cfg:    cfg,
		client: newChannelHTTPClient(cfg.TimeoutSeconds, cfg.InsecureSkipVerify),
	}, nil
}

func (s *pagerDutySender) Name() string { return ChannelPagerDuty }

func (s *pagerDutySender) Send(h Hit) error {
	payload := map[string]any{
		"routing_key":  s.cfg.RoutingKey,
		"event_action": "trigger",
		"dedup_key":    fmt.Sprintf("osctrl-%d-%s", h.RuleID, h.Entity),
		"payload": map[string]any{
			"summary":  fmt.Sprintf("%s: %s", h.RuleName, h.Detail),
			"source":   sourceForHit(h),
			"severity": s.cfg.Severity,
			"custom_details": map[string]any{
				"environment": h.Environment,
				"entity":      h.Entity,
				"node":        h.NodeUUID,
				"detail":      h.Detail,
			},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return postJSONWithRetry(s.client, s.cfg.Endpoint, body, nil)
}

func sourceForHit(h Hit) string {
	if h.NodeUUID != "" {
		return h.NodeUUID
	}
	if h.Environment != "" {
		return "osctrl/" + h.Environment
	}
	return "osctrl"
}
