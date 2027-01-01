package cache_test

import (
	"context"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/cache/cachetest"
	"github.com/stretchr/testify/require"
)

func TestKeyPrefix(t *testing.T) {
	cachetest.Run(t, func(t *testing.T, client *cache.Client) {
		ctx := context.Background()
		c := cache.NewRedisJSONCache[string](client, "osctrl:test:json")
		require.NoError(t, c.Delete(ctx, "k"))
		require.NoError(t, c.SetNX(ctx, "k", "first", time.Minute))
		require.NoError(t, c.SetNX(ctx, "k", "second", time.Minute))
		got, found, err := c.Get(ctx, "k")
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, "first", got)
		require.NoError(t, c.Set(ctx, "k", "third", time.Minute))
		require.NoError(t, c.Delete(ctx, "k"))
		_, found, err = c.Get(ctx, "k")
		require.NoError(t, err)
		require.False(t, found)

		// The second call answers from the hint the first one's script stored.
		hints := cache.NewSessionHints(client)
		hints.Invalidate(ctx, "console", 1, 2, "node")
		loads := 0
		for range 2 {
			active, err := hints.Active(ctx, "console", 1, 2, "node", func() (time.Time, error) { loads++; return time.Now(), nil })
			require.NoError(t, err)
			require.True(t, active)
		}
		require.Equal(t, 1, loads)
		hints.Invalidate(ctx, "console", 1, 2, "node")
	})
}
