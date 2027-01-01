package alerts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog/log"
)

// digest.go — Redis-backed alert digests.
//
// A rule with DigestMinutes > 0 does not notify on each hit. The first hit
// opens a digest window for the rule's grouping dimension; later hits in the
// same window only increment a counter. A periodic flusher claims windows
// whose deadline has passed and dispatches one summarized hit through the
// normal channel fan-out, so the digest carries the same history and audit
// trail as an ordinary notification.
//
// State is shared through Redis, so every osctrl-tls replica sees the same
// window and exactly one of them flushes it. A window is claimed atomically
// (read + delete), so a crash between claim and delivery can lose that one
// digest; a delivery failure is requeued with its count instead.

const (
	// digestKeyPrefix namespaces digest entries under the alert prefix.
	digestKeyPrefix = keyPrefix + "digest:"
	// digestClusterKeyPrefix replaces it on a cluster: the digest scripts use
	// two keys at once, and the hash tag keeps them on the same node. Single
	// nodes keep the plain prefix, so upgrading loses no open window.
	digestClusterKeyPrefix = keyPrefix + "{digest}:"
	// digestDueName ends the name of the sorted set of entries by deadline,
	// so the flusher never scans the whole keyspace.
	digestDueName = "due"
	// digestKeyGrace keeps a claimed-but-not-yet-flushed entry around long
	// enough for a replica that was down through the deadline.
	digestKeyGrace = 24 * time.Hour
	// digestFlushBatch bounds one flusher pass.
	digestFlushBatch = 100
	// digestRetryDelay is how long a failed digest delivery waits before
	// the flusher tries it again.
	digestRetryDelay = time.Minute
)

// digestEntry is one open digest window. Count is the number of hits, and
// FirstDetail is the first hit's context so the summary is recognizable.
type digestEntry struct {
	RuleID          uint   `json:"rule_id"`
	RuleName        string `json:"rule_name"`
	EnvironmentID   uint   `json:"environment_id"`
	Environment     string `json:"environment"`
	NodeUUID        string `json:"node_uuid"`
	Entity          string `json:"entity"`
	GroupBy         string `json:"group_by"`
	CooldownMinutes int    `json:"cooldown_minutes"`
	DigestMinutes   int    `json:"digest_minutes"`
	Channels        []uint `json:"channels"`
	FirstDetail     string `json:"first_detail"`
	Count           int    `json:"count"`
	StartedAt       int64  `json:"started_at"`
	DueAt           int64  `json:"due_at"`
}

// digestWindow resolves a rule's digest period. A non-positive value means
// the rule does not digest.
func digestWindow(minutes int) time.Duration {
	if minutes <= 0 {
		return 0
	}
	return time.Duration(minutes) * time.Minute
}

func (s *State) digestPrefix() string {
	if s.client.IsCluster() {
		return s.client.Key(digestClusterKeyPrefix)
	}
	return s.client.Key(digestKeyPrefix)
}

func (s *State) digestDueKey() string { return s.digestPrefix() + digestDueName }

// digestKey names a window by rule + grouping dimension. It mirrors claimKey
// so grouping also decides which hits share a digest.
func (s *State) digestKey(h Hit) string {
	prefix := s.digestPrefix()
	switch normalizeGroupBy(h.GroupBy) {
	case GroupByRule:
		return fmt.Sprintf("%srule:%d", prefix, h.RuleID)
	case GroupByNode:
		return fmt.Sprintf("%snode:%d:%s", prefix, h.RuleID, h.NodeUUID)
	case GroupByEntity:
		return fmt.Sprintf("%sentity:%d:%s", prefix, h.RuleID, h.Entity)
	default:
		digest := sha256.Sum256([]byte(h.Detail))
		return fmt.Sprintf("%sdetail:%d:%s:%s", prefix, h.RuleID, h.Entity, hex.EncodeToString(digest[:8]))
	}
}

// addDigestScript creates a window or increments an existing one. cjson is
// available in the Redis script runtime. ARGV: entry JSON, TTL ms, due unix.
var addDigestScript = redis.NewScript(`
local raw = redis.call("GET", KEYS[1])
if raw then
  local e = cjson.decode(raw)
  e["count"] = e["count"] + 1
  redis.call("SET", KEYS[1], cjson.encode(e), "PX", tonumber(ARGV[2]))
  redis.call("ZADD", KEYS[2], e["due_at"], KEYS[1])
  return cjson.encode(e)
end
redis.call("SET", KEYS[1], ARGV[1], "PX", tonumber(ARGV[2]))
redis.call("ZADD", KEYS[2], tonumber(ARGV[3]), KEYS[1])
return ARGV[1]
`)

// claimDigestScript removes one due window atomically. ARGV: now unix.
// Returns the entry JSON, or nil when it is absent or not due yet.
var claimDigestScript = redis.NewScript(`
local raw = redis.call("GET", KEYS[1])
if not raw then
  redis.call("ZREM", KEYS[2], KEYS[1])
  return nil
end
local e = cjson.decode(raw)
if tonumber(e["due_at"]) > tonumber(ARGV[1]) then
  return nil
end
redis.call("DEL", KEYS[1])
redis.call("ZREM", KEYS[2], KEYS[1])
return raw
`)

// requeueDigestScript merges a failed digest into a window that may have
// reopened while it was being delivered. ARGV: count, TTL ms, entry JSON,
// due unix.
var requeueDigestScript = redis.NewScript(`
local raw = redis.call("GET", KEYS[1])
if raw then
  local e = cjson.decode(raw)
  e["count"] = e["count"] + tonumber(ARGV[1])
  redis.call("SET", KEYS[1], cjson.encode(e), "PX", tonumber(ARGV[2]))
  redis.call("ZADD", KEYS[2], e["due_at"], KEYS[1])
  return 1
end
redis.call("SET", KEYS[1], ARGV[3], "PX", tonumber(ARGV[2]))
redis.call("ZADD", KEYS[2], tonumber(ARGV[4]), KEYS[1])
return 1
`)

// AddDigest buffers a hit into its rule's current window. It returns true
// when the hit was buffered; false (with no error) means the rule has no
// digest window and the caller should dispatch normally. A Redis error is
// returned so the caller can fail open and dispatch immediately.
func (s *State) AddDigest(ctx context.Context, h Hit) (bool, error) {
	window := digestWindow(h.DigestMinutes)
	if window <= 0 {
		return false, nil
	}
	now := s.now()
	entry := digestEntry{
		RuleID:          h.RuleID,
		RuleName:        h.RuleName,
		EnvironmentID:   h.EnvironmentID,
		Environment:     h.Environment,
		NodeUUID:        h.NodeUUID,
		Entity:          h.Entity,
		GroupBy:         normalizeGroupBy(h.GroupBy),
		CooldownMinutes: h.CooldownMinutes,
		DigestMinutes:   h.DigestMinutes,
		Channels:        h.Channels,
		FirstDetail:     h.Detail,
		Count:           1,
		StartedAt:       now.Unix(),
		DueAt:           now.Add(window).Unix(),
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return false, err
	}
	ttl := window + digestKeyGrace
	res, err := addDigestScript.Run(ctx, s.client,
		[]string{s.digestKey(h), s.digestDueKey()},
		string(raw), int64(ttl/time.Millisecond), entry.DueAt).Result()
	if err != nil {
		return false, err
	}
	return res != nil, nil
}

// ClaimDueDigests removes and returns up to limit windows whose deadline has
// passed. Each claim is atomic, so concurrent replicas never send the same
// window twice. A malformed entry is logged and skipped; it was already
// removed from the due set, so it cannot wedge the flusher.
func (s *State) ClaimDueDigests(ctx context.Context, now time.Time, limit int) ([]Hit, error) {
	if limit <= 0 {
		limit = digestFlushBatch
	}
	keys, err := s.client.ZRangeByScore(ctx, s.digestDueKey(), &redis.ZRangeBy{
		Min: "-inf", Max: strconv.FormatInt(now.Unix(), 10),
		Offset: 0, Count: int64(limit),
	}).Result()
	if err != nil {
		return nil, err
	}
	hits := make([]Hit, 0, len(keys))
	for _, key := range keys {
		raw, err := claimDigestScript.Run(ctx, s.client, []string{key, s.digestDueKey()}, now.Unix()).Result()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				continue
			}
			log.Warn().Err(err).Str("digest", key).Msg("alert digest: claim failed")
			continue
		}
		str, ok := raw.(string)
		if !ok || str == "" {
			continue
		}
		var entry digestEntry
		if err := json.Unmarshal([]byte(str), &entry); err != nil {
			log.Warn().Err(err).Str("digest", key).Msg("alert digest: dropping malformed entry")
			continue
		}
		hits = append(hits, entry.hit())
	}
	return hits, nil
}

// RequeueDigest puts a failed digest back for a later retry, merging it into
// a window that reopened for the same grouping key while it was in flight.
func (s *State) RequeueDigest(ctx context.Context, h Hit) error {
	entry := digestEntry{
		RuleID:          h.RuleID,
		RuleName:        h.RuleName,
		EnvironmentID:   h.EnvironmentID,
		Environment:     h.Environment,
		NodeUUID:        h.NodeUUID,
		Entity:          h.Entity,
		GroupBy:         normalizeGroupBy(h.GroupBy),
		CooldownMinutes: h.CooldownMinutes,
		DigestMinutes:   h.DigestMinutes,
		Channels:        h.Channels,
		FirstDetail:     h.DigestSample,
		Count:           max(1, h.DigestCount),
		StartedAt:       s.now().Unix(),
		DueAt:           s.now().Add(digestRetryDelay).Unix(),
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	ttl := digestRetryDelay + digestKeyGrace
	_, err = requeueDigestScript.Run(ctx, s.client,
		[]string{s.digestKey(h), s.digestDueKey()},
		entry.Count, int64(ttl/time.Millisecond), string(raw), entry.DueAt).Result()
	return err
}

// hit renders a claimed entry into the hit the dispatcher sends.
func (e digestEntry) hit() Hit {
	h := Hit{
		RuleID:          e.RuleID,
		RuleName:        e.RuleName,
		EnvironmentID:   e.EnvironmentID,
		Environment:     e.Environment,
		NodeUUID:        e.NodeUUID,
		Entity:          e.Entity,
		GroupBy:         e.GroupBy,
		CooldownMinutes: e.CooldownMinutes,
		DigestMinutes:   e.DigestMinutes,
		DigestCount:     e.Count,
		DigestSample:    e.FirstDetail,
		Channels:        e.Channels,
	}
	h.Detail = e.summary()
	return h
}

// summary is the notification text of a digest.
func (e digestEntry) summary() string {
	unit := "matches"
	if e.Count == 1 {
		unit = "match"
	}
	scope := e.Entity
	if scope == "" {
		scope = "the rule"
	}
	window := digestWindow(e.DigestMinutes)
	return truncateDetail(fmt.Sprintf(
		"%d %s in the last %s, grouped by %s, for %s. First match: %s",
		e.Count, unit, window, e.GroupBy, scope, e.FirstDetail))
}
