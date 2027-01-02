// Package ratelimit provides a small token-bucket rate-limit middleware
// used to protect anonymous attack surfaces (login, enroll) from
// brute-force / password-spray.
//
// The Limiter is keyed by a caller-supplied function (IP, IP+username,
// etc.) so the same primitive can fan out to per-endpoint policies.
package ratelimit

import (
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/utils"
	"golang.org/x/time/rate"
)

// DefaultMaxBuckets is the cap on the per-key map size. Once exceeded,
// new keys all share a single overflow bucket, so an attacker churning
// arbitrary keys (X-Forwarded-For spoofing or a similar primitive in a
// future surface) cannot grow the limiter's memory footprint unbounded.
const DefaultMaxBuckets = 100_000

// Limiter is a sharded map of token buckets keyed by an arbitrary string.
// Buckets age out after `evictAfter` of inactivity so the map doesn't grow
// unbounded. Eviction is amortized — the full O(N) scan runs at most once
// per `evictAfter/2` so a single hot-path Allow doesn't pay the cost.
// When the map exceeds maxBuckets, new keys collapse onto a shared
// overflow bucket; the spray still gets rate-limited (just not per-key)
// and memory stays bounded.
type Limiter struct {
	mu            sync.Mutex
	buckets       map[string]*entry
	overflow      *rate.Limiter
	maxBuckets    int
	rate          rate.Limit
	burst         int
	retryAfter    int
	evictAfter    time.Duration
	lastEviction  time.Time
	evictInterval time.Duration
	// redis, when set, makes the limiter shared across replicas. The memory
	// bucket remains as a fallback if Redis is temporarily unavailable.
	redis         *cache.Client
	redisPrefix   string
	lastRedisWarn atomic.Int64
}

type entry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// New returns a Limiter that allows up to `burst` events per key over `per`,
// with steady-state refill at `burst/per`. evictAfter is the inactivity
// window after which a key's bucket is forgotten — pick something larger
// than `per` so genuine retries don't reset their bucket.
//
// The bucket map is capped at DefaultMaxBuckets entries. Operators that
// need a different cap can construct via NewWithCap.
func New(burst int, per, evictAfter time.Duration) *Limiter {
	return NewWithCap(burst, per, evictAfter, DefaultMaxBuckets)
}

// NewWithCap is New with an explicit ceiling on the per-key map size.
func NewWithCap(burst int, per, evictAfter time.Duration, maxBuckets int) *Limiter {
	return newWithRetryAfter(burst, per, evictAfter, maxBuckets, 60)
}

// NewFromConfig returns a Limiter from service configuration values.
func NewFromConfig(cfg config.YAMLConfigurationRateLimit) *Limiter {
	maxBuckets := cfg.MaxBuckets
	if maxBuckets <= 0 {
		maxBuckets = DefaultMaxBuckets
	}
	return newWithRetryAfter(cfg.Burst, cfg.Period, cfg.EvictAfter, maxBuckets, cfg.RetryAfter)
}

// NewFromConfigWithRedis returns a Limiter shared across replicas through
// Redis. If client is nil it behaves exactly like NewFromConfig.
func NewFromConfigWithRedis(cfg config.YAMLConfigurationRateLimit, client *cache.Client) *Limiter {
	l := NewFromConfig(cfg)
	l.SetRedis(client)
	return l
}

// SetRedis switches the limiter to Redis-backed shared budgeting. Passing nil
// returns it to per-process memory mode.
func (l *Limiter) SetRedis(client *cache.Client) {
	if l == nil {
		return
	}
	l.redis = client
	if l.redisPrefix == "" {
		l.redisPrefix = "osctrl:ratelimit:"
	}
}

func newWithRetryAfter(burst int, per, evictAfter time.Duration, maxBuckets, retryAfter int) *Limiter {
	interval := evictAfter / 2
	if interval <= 0 {
		interval = time.Second
	}
	if maxBuckets <= 0 {
		maxBuckets = DefaultMaxBuckets
	}
	if burst <= 0 {
		burst = 1
	}
	if per <= 0 {
		per = time.Minute
	}
	r := rate.Every(per / time.Duration(burst))
	return &Limiter{
		buckets:       make(map[string]*entry),
		overflow:      rate.NewLimiter(r, burst),
		maxBuckets:    maxBuckets,
		rate:          r,
		burst:         burst,
		retryAfter:    retryAfter,
		evictAfter:    evictAfter,
		evictInterval: interval,
	}
}

// Allow returns true if the supplied key can perform one event under the
// current bucket state. Side-effect: the bucket is created on first use
// and idle buckets are GC'd opportunistically (at most once per
// evictInterval to keep the hot path constant-time). When the map is
// already at maxBuckets and the key has no existing bucket, the call
// falls back to the shared overflow bucket so memory stays bounded.
func (l *Limiter) Allow(key string) bool {
	if l.redis != nil {
		if allowed, ok := l.redisAllow(key); ok {
			return allowed
		}
	}
	return l.allowMemory(key)
}

func (l *Limiter) allowMemory(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.bucket(key, now, true).AllowN(now, 1)
}

// bucket returns key's limiter: its own bucket, the shared overflow bucket
// when the map is full and key has none, or — when create is false and the
// map has room — nil. create also refreshes lastSeen, creates the bucket,
// and runs the amortized eviction. Callers hold l.mu.
func (l *Limiter) bucket(key string, now time.Time, create bool) *rate.Limiter {
	if create && now.Sub(l.lastEviction) >= l.evictInterval {
		// Amortized eviction: walk the map only when the throttle says
		// it's time, keeping the lock-held duration bounded under load.
		for k, e := range l.buckets {
			if now.Sub(e.lastSeen) > l.evictAfter {
				delete(l.buckets, k)
			}
		}
		l.lastEviction = now
	}
	if e, ok := l.buckets[key]; ok {
		if create {
			e.lastSeen = now
		}
		return e.limiter
	}
	// New key. If the map is at the cap, route through the shared
	// overflow bucket — spray attackers can saturate it, but legitimate
	// keys that already have a bucket still get their own quota.
	if len(l.buckets) >= l.maxBuckets {
		return l.overflow
	}
	if !create {
		return nil
	}
	e := &entry{limiter: rate.NewLimiter(l.rate, l.burst), lastSeen: now}
	l.buckets[key] = e
	return e.limiter
}

// Exhausted reports whether key has no token left, without consuming one or
// creating a bucket. A key without its own bucket is exhausted only when the
// map is full and the shared overflow bucket is empty.
func (l *Limiter) Exhausted(key string) bool {
	if l.redis != nil {
		if exhausted, ok := l.redisExhausted(key); ok {
			return exhausted
		}
	}
	return l.exhaustedMemory(key)
}

func (l *Limiter) exhaustedMemory(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucket(key, now, false)
	return b != nil && b.TokensAt(now) < 1
}

// Attempt charges key only for failed attempts, atomically: under the lock
// it refuses (allowed false, check not run) when key has no token left,
// otherwise runs check and consumes a token when it fails. Concurrent
// failures therefore never exceed the budget. check runs under the
// limiter's lock, so it must be cheap (e.g. a secret comparison).
func (l *Limiter) Attempt(key string, check func() bool) (allowed, valid bool) {
	if l.redis != nil {
		if allowed, valid, ok := l.redisAttempt(key, check); ok {
			return allowed, valid
		}
	}
	return l.attemptMemory(key, check)
}

func (l *Limiter) attemptMemory(key string, check func() bool) (allowed, valid bool) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := l.bucket(key, now, false); b != nil && b.TokensAt(now) < 1 {
		return false, false
	}
	if check() {
		return true, true
	}
	l.bucket(key, now, true).AllowN(now, 1)
	return true, false
}

// Reject writes the limiter's 429 response with its Retry-After header.
func (l *Limiter) Reject(w http.ResponseWriter) {
	w.Header().Set("Retry-After", strconv.Itoa(l.retryAfter))
	http.Error(w, "too many requests", http.StatusTooManyRequests)
}

// HTTPMiddleware returns a middleware that rejects requests with 429 when
// `keyFn(r)` exceeds the limit. keyFn is responsible for choosing the
// dimension (e.g., utils.GetIP(r), or `utils.GetIP(r) + ":" + username`).
//
// onReject is invoked synchronously when a request is rejected — use it to
// emit an audit-log entry. May be nil.
func (l *Limiter) HTTPMiddleware(keyFn func(*http.Request) string, onReject func(*http.Request, string)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := keyFn(r)
			if !l.Allow(key) {
				if onReject != nil {
					onReject(r, key)
				}
				l.Reject(w)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// KeyByIP is a keyFn for per-client rate limiting. It returns utils.GetIP:
// the TCP peer, or the forwarded client when the peer is a configured trusted
// proxy. Without trusted proxies, clients behind a proxy share its budget.
//
// A client cannot change its key with forged forwarding headers as long as
// every trusted proxy sets or appends to X-Forwarded-For, or overwrites
// X-Real-IP; see utils.GetIP.
func KeyByIP(r *http.Request) string {
	return utils.GetIP(r)
}

// KeyByNetwork is KeyByIP with IPv6 addresses grouped by /64. One client
// usually controls a whole /64, so keying on the full address would give it
// a new budget per address. Use it where the limit stops guessing.
func KeyByNetwork(r *http.Request) string {
	key := utils.GetIP(r)
	addr, err := netip.ParseAddr(key)
	if err != nil {
		return key
	}
	if addr = addr.Unmap(); addr.Is4() {
		return addr.String()
	}
	// ponytail: a larger allocation (/48) still yields many keys; widen the
	// prefix if that is abused.
	return netip.PrefixFrom(addr.WithZone(""), 64).Masked().String()
}
