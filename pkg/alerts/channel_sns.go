package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sns"
)

// SNSConfig is the typed JSON config for AWS SNS.
type SNSConfig struct {
	TopicARN            string `json:"topicArn"`
	Region              string `json:"region"`
	Endpoint            string `json:"endpoint"`
	AllowPrivateTargets bool   `json:"allowPrivateTargets"`
}

type snsPublisher interface {
	Publish(ctx context.Context, params *sns.PublishInput, optFns ...func(*sns.Options)) (*sns.PublishOutput, error)
}

var newSNSPublisher = func(cfg SNSConfig) (snsPublisher, error) {
	awsCfg, err := config.LoadDefaultConfig(context.Background(), config.WithRegion(cfg.Region))
	if err != nil {
		return nil, fmt.Errorf("sns aws config: %w", err)
	}
	return sns.NewFromConfig(awsCfg, func(o *sns.Options) {
		if cfg.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.Endpoint)
		}
	}), nil
}

type snsSender struct {
	cfg       SNSConfig
	publisher snsPublisher
}

func buildSNS(cfg SNSConfig) (ChannelSender, error) {
	if strings.TrimSpace(cfg.TopicARN) == "" {
		return nil, fmt.Errorf("sns topic ARN is required")
	}
	if strings.TrimSpace(cfg.Region) == "" {
		return nil, fmt.Errorf("sns region is required")
	}
	if cfg.Endpoint != "" {
		if _, err := validateHTTPTarget(cfg.Endpoint, cfg.AllowPrivateTargets); err != nil {
			return nil, fmt.Errorf("sns %w", err)
		}
	}
	publisher, err := newSNSPublisher(cfg)
	if err != nil {
		return nil, err
	}
	return &snsSender{cfg: cfg, publisher: publisher}, nil
}

func (s *snsSender) Name() string { return ChannelSNS }

func (s *snsSender) Send(h Hit) error {
	message, err := json.Marshal(map[string]any{
		"rule":        h.RuleName,
		"rule_id":     h.RuleID,
		"environment": h.Environment,
		"node":        h.NodeUUID,
		"entity":      h.Entity,
		"detail":      h.Detail,
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	subject := h.RuleName
	if len(subject) > 100 {
		subject = subject[:100]
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err = s.publisher.Publish(ctx, &sns.PublishInput{
		TopicArn: aws.String(s.cfg.TopicARN),
		Subject:  aws.String(subject),
		Message:  aws.String(string(message)),
	})
	if err != nil {
		return fmt.Errorf("sns publish: %w", err)
	}
	return nil
}
