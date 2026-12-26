package queue

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/container-registry/harbor-scanner-snyk/pkg/persistence"
)

var errLeaseTaken = errors.New("another consumer holds the lease")

// The scripts act only if the lease still has the token of this consumer.
var (
	// The keys are the lease and the stream. The arguments are the token, the
	// lease duration in milliseconds, the consumer group, the consumer and the
	// delivery. XCLAIM resets the idle time, so no other consumer takes over.
	renewLeaseScript = redis.NewScript(`
		if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
		redis.call('PEXPIRE', KEYS[1], ARGV[2])
		redis.call('XCLAIM', KEYS[2], ARGV[3], ARGV[4], 0, ARGV[5], 'JUSTID')
		return 1`)

	releaseLeaseScript = redis.NewScript(`
		if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
		return 0`)
)

// acquireLease makes this consumer the only one that works on the delivery, or
// returns errLeaseTaken. The lease is renewed until release is called. The
// returned context carries the lease and is canceled if it is lost.
func (c *consumer) acquireLease(parent context.Context, deliveryID string) (ctx context.Context, release func(), err error) {
	key, token := c.stream+":lease:"+deliveryID, newID()
	drop := func() {
		// The parent can already be canceled. A lease that is not released
		// expires by itself.
		cleanup, cancelCleanup := context.WithTimeout(context.WithoutCancel(parent), time.Second)
		defer cancelCleanup()
		_ = releaseLeaseScript.Run(cleanup, c.rdb, []string{key}, token).Err()
	}
	acquired, err := c.rdb.SetNX(parent, key, token, c.leaseDuration).Result()
	if err != nil || !acquired {
		// Redis may have set the lease although its answer got lost. The client
		// then tries again and finds the lease of its own first try.
		drop()
	}
	if err != nil {
		return nil, nil, fmt.Errorf("acquiring lease: %w", err)
	}
	if !acquired {
		return nil, nil, errLeaseTaken
	}

	ctx, cancel := context.WithCancel(persistence.WithLease(parent, key, token))
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		defer cancel()
		c.renewLease(ctx, key, token, deliveryID)
	}()

	return ctx, func() {
		cancel()
		<-stopped
		drop()
	}, nil
}

// renewLease returns when ctx is done or the lease is lost.
func (c *consumer) renewLease(ctx context.Context, key, token, deliveryID string) {
	ticker := time.NewTicker(c.leaseDuration / 3)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		renewed, err := renewLeaseScript.Run(ctx, c.rdb, []string{key, c.stream}, token,
			c.leaseDuration.Milliseconds(), workerGroup, c.name, deliveryID).Int()
		if err != nil || renewed != 1 {
			if ctx.Err() == nil {
				slog.Error("Lost scan lease", slog.String("delivery", deliveryID), slog.Any("error", err))
			}
			return
		}
		c.beat()
	}
}
