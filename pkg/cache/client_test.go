package cache

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestConnectSingleNode(t *testing.T) {
	for name, tt := range map[string]struct {
		cfg  config.YAMLConfigurationRedis
		addr string
		db   int
	}{
		"host and port":     {config.YAMLConfigurationRedis{Host: "h", Port: 1234, DB: 3}, "h:1234", 3},
		"connection string": {config.YAMLConfigurationRedis{Host: "h", Port: 1, ConnectionString: "redis://other:99/2"}, "other:99", 2},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := connect(tt.cfg)
			require.NoError(t, err)
			defer func() { _ = c.Close() }()
			require.False(t, c.IsCluster())
			require.Equal(t, "osctrl:x", c.Key("osctrl:x"), "no prefix by default")
			opt := c.UniversalClient.(*redis.Client).Options()
			require.Equal(t, tt.addr, opt.Addr)
			require.Equal(t, tt.db, opt.DB)
		})
	}
}

func TestConnectCluster(t *testing.T) {
	c, err := connect(config.YAMLConfigurationRedis{
		ConnectionString: "rediss://user:p%40ss@vk1:6379/0?addr=vk2:6379", Cluster: true, KeyPrefix: "team_a:",
	})
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.True(t, c.IsCluster())
	require.Equal(t, "team_a:osctrl:x", c.Key("osctrl:x"))
	opt := c.UniversalClient.(*redis.ClusterClient).Options()
	require.Equal(t, []string{"vk1:6379", "vk2:6379"}, opt.Addrs)
	require.Equal(t, "user", opt.Username)
	require.Equal(t, "p@ss", opt.Password)
	// Nodes are found by IP, so their certificates are checked for this name.
	require.Equal(t, "vk1", opt.TLSConfig.ServerName)
}

func TestConnectRejectsBadClusterConfig(t *testing.T) {
	for name, cfg := range map[string]config.YAMLConfigurationRedis{
		"db":                {Host: "h", Port: 1, DB: 1},
		"db in the URL":     {ConnectionString: "redis://h:1/1"},
		"unix socket":       {ConnectionString: "unix:///run/redis.sock"},
		"malformed URL":     {Host: "h", Port: 1, ConnectionString: "http://user:hunter2@h:1"},
		"malformed URL, 2":  {Host: "h", Port: 1, ConnectionString: "redis://user:hunter2@h:bad port"},
		"not a URL at all.": {Host: "h", Port: 1, ConnectionString: "hunter2"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.Cluster = true
			_, err := connect(cfg)
			require.ErrorIs(t, err, ErrInvalidConfig)
			require.NotContains(t, err.Error(), "hunter2")
		})
	}
}

// A Redis that accepts connections and never answers must not hold a request
// longer than the caller's deadline: every cache falls back to SQL on time.
func TestContextDeadlineApplies(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	for name, cluster := range map[string]bool{"single": false, "cluster": true} {
		t.Run(name, func(t *testing.T) {
			c, err := connect(config.YAMLConfigurationRedis{ConnectionString: "redis://" + ln.Addr().String(), Cluster: cluster})
			require.NoError(t, err)
			defer func() { _ = c.Close() }()
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			start := time.Now()
			require.Error(t, c.Get(ctx, "k").Err())
			require.Less(t, time.Since(start), time.Second)
		})
	}
}

func TestNilClientKey(t *testing.T) {
	var c *Client
	require.Equal(t, "k", c.Key("k"))
	require.False(t, c.IsCluster())
}
