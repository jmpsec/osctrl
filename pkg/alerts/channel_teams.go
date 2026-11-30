package alerts

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// TeamsConfig is the typed JSON config for Microsoft Teams incoming webhooks.
type TeamsConfig struct {
	URL                 string `json:"url"`
	TimeoutSeconds      int    `json:"timeoutSeconds"`
	InsecureSkipVerify  bool   `json:"insecureSkipVerify"`
	AllowPrivateTargets bool   `json:"allowPrivateTargets"`
}

type teamsSender struct {
	cfg    TeamsConfig
	client *http.Client
}

func buildTeams(cfg TeamsConfig) (ChannelSender, error) {
	if cfg.URL == "" {
		return nil, fmt.Errorf("teams webhook url is required")
	}
	if _, err := validateHTTPTarget(cfg.URL, cfg.AllowPrivateTargets); err != nil {
		return nil, fmt.Errorf("teams %w", err)
	}
	return &teamsSender{
		cfg:    cfg,
		client: newChannelHTTPClient(cfg.TimeoutSeconds, cfg.InsecureSkipVerify),
	}, nil
}

func (s *teamsSender) Name() string { return ChannelTeams }

func (s *teamsSender) Send(h Hit) error {
	payload := map[string]any{
		"@type":      "MessageCard",
		"@context":   "https://schema.org/extensions",
		"summary":    h.RuleName,
		"themeColor": "D93025",
		"title":      h.RuleName,
		"text":       teamsText(h),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return postJSONWithRetry(s.client, s.cfg.URL, body, nil)
}

func teamsText(h Hit) string {
	text := h.Detail
	if h.Environment != "" {
		text += "\n\nEnvironment: " + h.Environment
	}
	if h.Entity != "" {
		text += "\nEntity: " + h.Entity
	}
	if h.NodeUUID != "" {
		text += "\nNode: " + h.NodeUUID
	}
	return text
}
