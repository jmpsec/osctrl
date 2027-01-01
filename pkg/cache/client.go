package cache

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/maintnotifications"
	"github.com/rs/zerolog/log"
)

// ErrInvalidConfig marks a redis configuration that no retry can fix.
var ErrInvalidConfig = errors.New("invalid redis configuration")

// Client is a connection to Redis or Valkey, single-node or cluster, plus the
// prefix for every key and channel osctrl uses on it. Commands do not add the
// prefix themselves: build each name with Key.
type Client struct {
	redis.UniversalClient
	prefix string
}

// NewClient wraps conn; keyPrefix is prepended as is by Key.
func NewClient(conn redis.UniversalClient, keyPrefix string) *Client {
	return &Client{UniversalClient: conn, prefix: keyPrefix}
}

// Key returns the name to use on the server for an osctrl key or channel.
func (c *Client) Key(name string) string {
	if c == nil {
		return name
	}
	return c.prefix + name
}

// IsCluster reports whether keys are spread over several nodes, where a script
// or transaction can only use keys that share a hash tag.
func (c *Client) IsCluster() bool {
	if c == nil {
		return false
	}
	_, ok := c.UniversalClient.(*redis.ClusterClient)
	return ok
}

// connect builds the client cfg asks for, without contacting the server.
func connect(cfg config.YAMLConfigurationRedis) (*Client, error) {
	if cfg.Cluster {
		opt, err := clusterOptions(cfg)
		if err != nil {
			return nil, err
		}
		return NewClient(redis.NewClusterClient(opt), cfg.KeyPrefix), nil
	}
	opt, err := redis.ParseURL(cfg.ConnectionString)
	if err != nil {
		if cfg.ConnectionString != "" {
			// The error is left out: it can repeat the URL's credentials.
			log.Warn().Msg("redis.connectionString is not a valid URL and is ignored; using redis.host and redis.port")
		}
		opt = &redis.Options{
			Addr:     PrepareAddr(cfg),
			Password: cfg.Password,
			DB:       cfg.DB,
		}
	}
	// Callers bound each command with a context deadline, which go-redis v9
	// ignores unless told otherwise. The rest keeps connections to plain RESP2
	// commands that every supported server and restricted login accepts, and
	// leaves retrying the connection to redis.connRetry.
	opt.ContextTimeoutEnabled = true
	opt.Protocol = 2
	opt.DisableIdentity = true
	opt.MaintNotificationsConfig = &maintnotifications.Config{Mode: maintnotifications.ModeDisabled}
	opt.DialerRetries = 1
	return NewClient(redis.NewClient(opt), cfg.KeyPrefix), nil
}

// clusterOptions uses the configured address as the seed the other nodes are
// discovered from. A connection string can add more seeds with ?addr=host:port.
func clusterOptions(cfg config.YAMLConfigurationRedis) (*redis.ClusterOptions, error) {
	opt := &redis.ClusterOptions{Addrs: []string{PrepareAddr(cfg)}, Password: cfg.Password}
	db := strconv.Itoa(cfg.DB)
	if cfg.ConnectionString != "" {
		var err error
		if opt, err = redis.ParseClusterURL(cfg.ConnectionString); err != nil {
			// Not wrapped: the parser's error can repeat the URL's credentials.
			return nil, fmt.Errorf("%w: redis.cluster needs redis.connectionString to be a redis:// or rediss:// URL", ErrInvalidConfig)
		}
		// ParseClusterURL ignores the database.
		u, err := url.Parse(cfg.ConnectionString)
		if err != nil {
			return nil, fmt.Errorf("%w: redis.connectionString is not a URL", ErrInvalidConfig)
		}
		db = strings.Trim(u.Path, "/")
	}
	if db != "" && db != "0" {
		return nil, fmt.Errorf("%w: redis.cluster only has database 0, got %s; use redis.keyPrefix to keep deployments apart", ErrInvalidConfig, db)
	}
	// The same as for a single node, above.
	opt.ContextTimeoutEnabled = true
	opt.Protocol = 2
	opt.DisableIdentity = true
	opt.MaintNotificationsConfig = &maintnotifications.Config{Mode: maintnotifications.ModeDisabled}
	opt.DialerRetries = 1
	return opt, nil
}
