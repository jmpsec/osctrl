# Alert channels: payloads, retries and rate limits

This page describes what osctrl sends to each alert channel, how delivery
failures are retried, and how to keep a noisy rule inside a provider's
rate limit. The channel registry and field schemas live in
[`pkg/alerts/channels.go`](../pkg/alerts/channels.go).

## Dispatch behavior shared by every channel

- **One message per notification.** A rule match fans out independently to
  every channel attached to the rule. One failing channel never blocks the
  others, and each successfully delivered channel gets its own
  `alert_history` row.
- **Cooldown and digests bound the volume.** A rule's `cooldown_minutes`
  collapses repeats per `group_by` (`detail`, `entity`, `node`, or `rule`).
  `digest_minutes` instead buffers the window and sends one summarized
  message with the match count. A digest carries the same channels and
  history row as an ordinary alert.
- **HTTP retries** (webhook, Teams, PagerDuty, Opsgenie) make at most three
  attempts. Connection errors, `429 Too Many Requests`, and `5xx` responses
  are retried with capped exponential backoff starting at 500 ms; any other
  `4xx` is treated as a permanent rejection and is not retried. Slack and
  SNS use the provider SDK/client and have no extra retry loop.
- **Timeouts:** 10 seconds by default for HTTP channels
  (`timeoutSeconds`), 10 seconds for Slack, 60 seconds for the SMTP
  exchange, and 15 seconds for an SNS publish. A channel test from the UI
  or API is capped at 15 seconds.
- **Endpoint safety:** operator-supplied HTTP targets must be `http` or
  `https` and must not resolve to loopback or private addresses unless
  `allowPrivateTargets` is explicitly enabled. TLS verification can be
  disabled only with `insecureSkipVerify`.
- **Secrets** (webhook URLs and HMAC secrets, SMTP passwords, Slack tokens
  and signing secrets, PagerDuty routing keys, Opsgenie API keys) are
  redacted in API responses and never written to alert history or logs.
- **No internal per-channel rate limiter.** osctrl does not queue or
  throttle per provider. Size the cooldown or digest window for the
  provider's quota; retries can otherwise multiply a burst.

## Channels

### webhook

Config: `url` (required), `secret`, `timeoutSeconds`, `insecureSkipVerify`,
`allowPrivateTargets`.

The body is JSON:

```json
{
  "rule": "sudoers-write",
  "rule_id": 12,
  "environment": "production",
  "node": "ABC12345-0000-0000-0000-000000000001",
  "entity": "ABC12345-0000-0000-0000-000000000001:file_events",
  "detail": "/etc/sudoers",
  "timestamp": "2026-12-05T22:00:00Z"
}
```

When `secret` is set, the request carries
`X-Osctrl-Signature: <hex HMAC-SHA256 of the body>`. Treat the URL as a
secret: some receivers put an unguessable token in the path.

### email

Config: `host`, `port` (default 587), `username`, `password`, `from`, `to`
(comma-separated), `starttls`.

The message is `text/plain; charset=UTF-8` with the subject
`[osctrl] alert: <rule> (env <environment>)` and a body containing the rule,
environment, node, entity, matched detail, and UTC timestamp. Port 465 uses
implicit TLS, other ports use STARTTLS when `starttls` is true. Rate and
message-size limits come from your SMTP relay; a relay that throttles
delivery surfaces as a channel failure and does not block other channels.

### slack

Config: `token` (bot token with `chat:write`, and `users:read.email` for
approval buttons), `channel` (channel ID), `signingSecret` (optional).

Sends `chat.postMessage` with the escaped rule and detail as `text` and a
`mrkdwn` section block. When a hit carries actions (Santa approval requests)
and a signing secret is set, an actions block adds the buttons. Slack's
per-channel and per-method rate limits apply; use a cooldown for repetitive
rules. Interactivity callbacks are signed with the channel's signing secret.

### teams

Config: `url` (incoming webhook URL, required), `timeoutSeconds`,
`insecureSkipVerify`, `allowPrivateTargets`. The URL is treated as a secret.

Sends a `MessageCard` with `summary` and `title` set to the rule name,
`themeColor` `#D93025`, and text containing the detail, environment, entity,
and node. Teams connectors throttle per webhook; a digest is the simplest
way to stay under that limit.

### pagerduty

Config: `routingKey` (Events API v2 integration key, required), `endpoint`
(optional override), `severity` (`critical`, `error`, `warning`, or `info`;
default `error`), `timeoutSeconds`, `insecureSkipVerify`,
`allowPrivateTargets`. The routing key is a secret.

Sends an Events API v2 `trigger`:

```json
{
  "routing_key": "…",
  "event_action": "trigger",
  "dedup_key": "osctrl-12-<entity>",
  "payload": {
    "summary": "<rule>: <detail>",
    "source": "<node or environment>",
    "severity": "error",
    "custom_details": {
      "environment": "production",
      "entity": "…",
      "node": "…",
      "detail": "…"
    }
  }
}
```

The stable `dedup_key` means a repeat within PagerDuty's deduplication
window is attached to the same incident rather than opening a new one.
PagerDuty's Events API rate limits still apply to new events.

### opsgenie

Config: `apiKey` (required, secret), `endpoint` (optional override),
`priority` (`P1`–`P5`, default `P3`), `timeoutSeconds`,
`insecureSkipVerify`, `allowPrivateTargets`.

Sends an Alert API create request with `alias` set to the stable
`osctrl-<rule>-<entity>` value and `message`, `description`, `priority`, and
`details` (environment, entity, node). The alias lets Opsgenie deduplicate
repeats. Requests are sent with `Authorization: GenieKey <apiKey>`; Opsgenie
Alert API limits apply per integration.

### sns

Config: `topicArn` and `region` (required), `endpoint` (optional, for
LocalStack-style targets), `allowPrivateTargets`.

Publishes a JSON message to the topic using the default AWS credential
chain; AWS keys are never stored in the channel config. The subject is the
rule name truncated to 100 characters. The message is:

```json
{
  "rule": "sudoers-write",
  "rule_id": 12,
  "environment": "production",
  "node": "…",
  "entity": "…",
  "detail": "…",
  "timestamp": "2026-12-05T22:00:00Z"
}
```

SNS topic and account publish quotas, plus any subscription delivery
limits, apply. A publish is attempted once with a 15-second timeout.

## Choosing a grouping and digest window

- `group_by: detail` (default) keeps different matches on the same node
  apart; it is the noisiest choice.
- `group_by: entity` collapses different details of the same entity;
  `group_by: node` collapses every match on one node; `group_by: rule`
  collapses the whole fleet into one notification per window.
- `digest_minutes` is the strongest noise reduction: one message per group
  per window, with a count and the first match's context. A provider that
  rate-limits aggressively is usually better served by a digest than by a
  long cooldown, because the digest still reports that activity happened.
- Hits carrying Slack approval buttons are never digested: they always
  deliver individually so the buttons stay actionable.

Provider quotas change; check each provider's current documentation before
setting a very short cooldown or digest window for a high-volume rule.
