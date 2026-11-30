package alerts

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/stretchr/testify/require"
)

func TestTeamsDeliversMessageCard(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sender, err := buildTeams(TeamsConfig{URL: srv.URL, AllowPrivateTargets: true})
	require.NoError(t, err)
	require.NoError(t, sender.Send(Hit{RuleName: "sudoers", Environment: "prod", Entity: "n:q", Detail: "/etc/sudoers changed"}))

	require.Equal(t, "MessageCard", body["@type"])
	require.Equal(t, "sudoers", body["title"])
	require.Contains(t, body["text"], "/etc/sudoers changed")
	require.Contains(t, body["text"], "Environment: prod")
}

func TestTeamsRejectsPrivateTargetByDefault(t *testing.T) {
	_, err := buildTeams(TeamsConfig{URL: "http://127.0.0.1:1/hook"})
	require.Error(t, err)
}

func TestPagerDutyDeliversEventsV2(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	sender, err := buildPagerDuty(PagerDutyConfig{
		RoutingKey: "rk", Endpoint: srv.URL, Severity: "warning", AllowPrivateTargets: true,
	})
	require.NoError(t, err)
	require.NoError(t, sender.Send(Hit{RuleName: "sudoers", RuleID: 7, Environment: "prod", NodeUUID: "NODE", Entity: "NODE", Detail: "changed"}))

	require.Equal(t, "rk", body["routing_key"])
	require.Equal(t, "trigger", body["event_action"])
	payload := body["payload"].(map[string]any)
	require.Equal(t, "warning", payload["severity"])
	require.Equal(t, "NODE", payload["source"])
}

func TestOpsgenieDeliversAlert(t *testing.T) {
	var body map[string]any
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	sender, err := buildOpsgenie(OpsgenieConfig{
		APIKey: "key", Endpoint: srv.URL, Priority: "p2", AllowPrivateTargets: true,
	})
	require.NoError(t, err)
	require.NoError(t, sender.Send(Hit{RuleName: "sudoers", RuleID: 7, Environment: "prod", Entity: "n:q", Detail: "changed"}))

	require.Equal(t, "GenieKey key", auth)
	require.Equal(t, "P2", body["priority"])
	require.Contains(t, body["message"], "sudoers")
}

func TestOutboundChannelSecretsAreRedacted(t *testing.T) {
	for typ, secret := range map[string]string{
		ChannelTeams:     "url",
		ChannelPagerDuty: "routingKey",
		ChannelOpsgenie:  "apiKey",
	} {
		cfg := `{"` + secret + `":"super-secret"}`
		redacted := RedactedChannelConfig(typ, cfg)
		require.Contains(t, redacted, `"***"`, typ)
		require.NotContains(t, redacted, "super-secret", typ)
	}
}

type fakeSNSPublisher struct {
	input *sns.PublishInput
}

func (f *fakeSNSPublisher) Publish(_ context.Context, params *sns.PublishInput, _ ...func(*sns.Options)) (*sns.PublishOutput, error) {
	f.input = params
	return &sns.PublishOutput{MessageId: aws.String("msg")}, nil
}

func TestSNSDeliversMessage(t *testing.T) {
	fake := &fakeSNSPublisher{}
	original := newSNSPublisher
	newSNSPublisher = func(SNSConfig) (snsPublisher, error) { return fake, nil }
	t.Cleanup(func() { newSNSPublisher = original })

	sender, err := buildSNS(SNSConfig{TopicARN: "arn:aws:sns:us-east-1:1:topic", Region: "us-east-1"})
	require.NoError(t, err)
	require.NoError(t, sender.Send(Hit{RuleName: "sudoers", Detail: "changed"}))

	require.NotNil(t, fake.input)
	require.Equal(t, "arn:aws:sns:us-east-1:1:topic", aws.ToString(fake.input.TopicArn))
	require.True(t, strings.Contains(aws.ToString(fake.input.Message), "sudoers"))
}

func TestSNSRequiresTopicAndRegion(t *testing.T) {
	_, err := buildSNS(SNSConfig{Region: "us-east-1"})
	require.Error(t, err)
	_, err = buildSNS(SNSConfig{TopicARN: "arn"})
	require.Error(t, err)
}
