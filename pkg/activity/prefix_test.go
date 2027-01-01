package activity

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/cache/cachetest"
	"github.com/stretchr/testify/require"
)

func TestKeyPrefix(t *testing.T) {
	cachetest.Run(t, func(t *testing.T, client *cache.Client) {
		ctx := context.Background()
		now := time.Now().UTC()
		env := fmt.Sprintf("env-%d", now.UnixNano())
		s := NewRedisStore(client, "", 1, time.Minute)
		require.NoError(t, s.IncrementMany(ctx, []Event{
			{EnvUUID: env, NodeUUID: "N", Type: EventStatusError, At: now, Count: 3},
			{EnvUUID: env, NodeUUID: "N", Type: EventEnroll, At: now, Count: 2},
		}))
		top, err := s.TopErrorNodes(ctx, env, now, 1, 10)
		require.NoError(t, err)
		require.Len(t, top, 1)
		_, err = s.ReadSeries(ctx, env, []string{"N", "M"}, now, 2)
		require.NoError(t, err)
		series, err := s.ReadEnvSeries(ctx, env, now, 1)
		require.NoError(t, err)
		if t.Name() == "TestKeyPrefix/real_cluster" { // the in-memory servers have no BITFIELD
			require.Equal(t, uint16(2), series.Enroll[now.Hour()])
		}
	})
}
