package nodeconfig

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/cache/cachetest"
	"github.com/stretchr/testify/require"
)

func TestKeyPrefix(t *testing.T) {
	cachetest.Run(t, func(t *testing.T, client *cache.Client) {
		ctx := context.Background()
		s := storeFor(client)
		for _, key := range []string{cacheKey(uuid.NewString()), flagsCacheKey(uuid.NewString())} {
			won, err := s.setNX(ctx, key, "a", time.Minute)
			require.NoError(t, err)
			require.True(t, won)
			require.NoError(t, s.set(ctx, key, "b", time.Minute))
			got, ok, err := s.get(ctx, key)
			require.NoError(t, err)
			require.True(t, ok)
			require.Equal(t, "b", got)
		}
	})
}
