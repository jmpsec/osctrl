package ratelimit

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func newRedisTestLimiter(t *testing.T, burst int) (*Limiter, *miniredis.Miniredis) {
	t.Helper()
	server := miniredis.RunT(t)
	client := cache.NewClient(redis.NewClient(&redis.Options{Addr: server.Addr()}), "")
	t.Cleanup(func() { _ = client.Close() })
	cfg := config.YAMLConfigurationRateLimit{
		Burst:      burst,
		Period:     time.Hour,
		EvictAfter: 2 * time.Hour,
		RetryAfter: 60,
	}
	return NewFromConfigWithRedis(cfg, client), server
}

func TestRedisAllowIsSharedAcrossInstances(t *testing.T) {
	first, server := newRedisTestLimiter(t, 2)
	client := cache.NewClient(redis.NewClient(&redis.Options{Addr: server.Addr()}), "")
	t.Cleanup(func() { _ = client.Close() })
	second := NewFromConfigWithRedis(config.YAMLConfigurationRateLimit{
		Burst: 2, Period: time.Hour, EvictAfter: 2 * time.Hour, RetryAfter: 60,
	}, client)

	require.True(t, first.Allow("k"))
	require.True(t, second.Allow("k"))
	require.False(t, first.Allow("k"))
	require.False(t, second.Allow("k"))
}

func TestRedisAttemptChargesOnlyFailures(t *testing.T) {
	limiter, _ := newRedisTestLimiter(t, 2)
	ok := func() bool { return true }
	bad := func() bool { return false }

	require.Equal(t, [2]bool{true, true}, attempt(limiter, "k", ok))
	require.Equal(t, [2]bool{true, false}, attempt(limiter, "k", bad))
	require.Equal(t, [2]bool{true, false}, attempt(limiter, "k", bad))
	require.Equal(t, [2]bool{false, false}, attempt(limiter, "k", bad))
}

func attempt(l *Limiter, key string, check func() bool) [2]bool {
	allowed, valid := l.Attempt(key, check)
	return [2]bool{allowed, valid}
}

func TestRedisExhaustedDoesNotCreateBucket(t *testing.T) {
	limiter, server := newRedisTestLimiter(t, 2)
	require.False(t, limiter.Exhausted("k"))
	require.False(t, server.Exists("osctrl:ratelimit:k"))

	require.True(t, limiter.Allow("k"))
	require.False(t, limiter.Exhausted("k"))
	require.True(t, limiter.Allow("k"))
	require.True(t, limiter.Exhausted("k"))
}

func TestRedisFailureFallsBackToMemory(t *testing.T) {
	server := miniredis.RunT(t)
	client := cache.NewClient(redis.NewClient(&redis.Options{Addr: server.Addr()}), "")
	t.Cleanup(func() { _ = client.Close() })
	limiter := NewFromConfigWithRedis(config.YAMLConfigurationRateLimit{
		Burst: 1, Period: time.Hour, EvictAfter: 2 * time.Hour, RetryAfter: 60,
	}, client)

	server.Close()
	require.True(t, limiter.Allow("k"))
	require.False(t, limiter.Allow("k"))
}
