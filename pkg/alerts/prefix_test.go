package alerts

import (
	"context"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/cache/cachetest"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestKeyPrefix(t *testing.T) {
	cachetest.Run(t, func(t *testing.T, client *cache.Client) {
		ctx := context.Background()
		now := time.Now()
		rule := uint(now.UnixNano() % 1e9) // fresh keys on a server that keeps them
		s := NewState(client)
		s.now = func() time.Time { return now }

		h := Hit{RuleID: rule, NodeUUID: "N", Entity: "E", Detail: "d", DigestMinutes: 1}
		for _, want := range []bool{true, false} {
			ok, err := s.Claim(ctx, h)
			require.NoError(t, err)
			require.Equal(t, want, ok)
		}
		s.Release(ctx, h)
		ok, err := s.Claim(ctx, h)
		require.NoError(t, err)
		require.True(t, ok)
		ok, err = s.ClaimSuppressionAudit(ctx, h, 1)
		require.NoError(t, err)
		require.True(t, ok)

		// Digest scripts use two keys, and claims use names read from Redis.
		for range 2 {
			ok, err = s.AddDigest(ctx, h)
			require.NoError(t, err)
			require.True(t, ok)
		}
		due, err := s.ClaimDueDigests(ctx, now.Add(2*time.Minute), 0)
		require.NoError(t, err)
		require.Len(t, due, 1)
		require.Equal(t, 2, due[0].DigestCount)
		require.NoError(t, s.RequeueDigest(ctx, due[0]))
		due, err = s.ClaimDueDigests(ctx, now.Add(time.Hour), 0)
		require.NoError(t, err)
		require.Len(t, due, 1)
		require.Equal(t, 2, due[0].DigestCount)

		inactive := &redisInactiveState{client: client}
		require.NoError(t, inactive.save(ctx, map[string]bool{"N": true}))
		got, err := inactive.load(ctx)
		require.NoError(t, err)
		require.Equal(t, map[string]bool{"N": true}, got)
		require.NoError(t, inactive.save(ctx, nil))

		cursor := &redisVulnCursor{client: client, key: vulnCursorKey()}
		require.NoError(t, cursor.save(ctx, 7))
		id, ok, err := cursor.load(ctx)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, uint(7), id)

		lock, other := &redisVulnLock{client: client}, &redisVulnLock{client: client}
		require.True(t, lock.acquire(ctx))
		require.False(t, other.acquire(ctx))
		lock.release(ctx)
		require.True(t, other.acquire(ctx))
		other.release(ctx)

		budget := &redisVulnBudget{client: client, now: s.now}
		granted, digest, err := budget.take(ctx, vulnKindNew, rule, 1, maxVulnHitsPerRule+1)
		require.NoError(t, err)
		require.Equal(t, maxVulnHitsPerRule, granted)
		require.True(t, digest)
	})
}

// Upgrading a single-node install must keep finding its open digests, while a
// cluster needs both script keys on one node.
func TestDigestKeys(t *testing.T) {
	h := Hit{RuleID: 5, GroupBy: GroupByRule}
	single := NewState(cache.NewClient(redis.NewClient(&redis.Options{}), ""))
	require.Equal(t, "osctrl:alert:digest:rule:5", single.digestKey(h))
	require.Equal(t, "osctrl:alert:digest:due", single.digestDueKey())
	cluster := NewState(cache.NewClient(redis.NewClusterClient(&redis.ClusterOptions{}), "p:"))
	require.Equal(t, "p:osctrl:alert:{digest}:rule:5", cluster.digestKey(h))
	require.Equal(t, "p:osctrl:alert:{digest}:due", cluster.digestDueKey())
}
