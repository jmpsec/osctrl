package baselines

import (
	"context"
	"testing"

	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/cache/cachetest"
	"github.com/stretchr/testify/require"
)

func TestKeyPrefix(t *testing.T) {
	cachetest.Run(t, func(t *testing.T, client *cache.Client) {
		ctx := context.Background()
		a, b := NewRedisLocker(client), NewRedisLocker(client)
		require.True(t, a.Acquire(ctx))
		require.False(t, b.Acquire(ctx))
		a.Release(ctx)
		require.True(t, b.Acquire(ctx))
		b.Release(ctx)
	})
}
