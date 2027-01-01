package ratelimit

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/cache/cachetest"
	"github.com/stretchr/testify/require"
)

func TestKeyPrefix(t *testing.T) {
	cachetest.Run(t, func(t *testing.T, client *cache.Client) {
		// Two limiters only share a budget when Redis keeps it.
		a, b := New(1, time.Hour, 2*time.Hour), New(1, time.Hour, 2*time.Hour)
		a.SetRedis(client)
		b.SetRedis(client)
		key := uuid.NewString()
		require.True(t, a.Allow(key))
		require.False(t, b.Allow(key))
		require.True(t, b.Exhausted(key))

		key = uuid.NewString()
		allowed, valid := a.Attempt(key, func() bool { return false })
		require.True(t, allowed)
		require.False(t, valid)
		allowed, _ = b.Attempt(key, func() bool { return true })
		require.False(t, allowed)
	})
}
