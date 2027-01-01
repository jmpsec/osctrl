package queries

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
		c := NewQueryDispatchCache(client, time.Minute)
		id := uint(time.Now().UnixNano())
		lookups := 0
		read := func() {
			_, _, err := c.read(ctx, id, func() (QueryReadQueries, bool, error) { lookups++; return nil, false, nil })
			require.NoError(t, err)
		}
		read()
		read()
		require.Equal(t, 1, lookups, "the transaction must store the empty result")
		c.InvalidateMany(ctx, []uint{id, id + 1, id + 2})
		read()
		require.Equal(t, 2, lookups)
		c.Invalidate(ctx, id)
		none, err := c.HasNoPendingQueries(ctx, id)
		require.NoError(t, err)
		require.False(t, none)
	})
}
