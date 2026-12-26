package queue

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/redis/go-redis/v9"
)

// healthTimeout is below the usual timeout of a readiness probe, so that a slow
// Redis server gives an error with a reason and not a probe without an answer.
const healthTimeout = 2 * time.Second

// CheckBackend returns an error if the Redis server cannot recover abandoned
// scans. It asks for the command, not the version, so that it accepts Valkey.
func CheckBackend(ctx context.Context, rdb *redis.Client) error {
	commands, err := rdb.Do(ctx, "COMMAND", "INFO", "XAUTOCLAIM").Slice()
	if err != nil {
		return fmt.Errorf("checking the commands of the Redis server: %w", err)
	}
	if len(commands) != 1 || commands[0] == nil {
		return errors.New("the scan queue needs the XAUTOCLAIM command of Redis 6.2 or a compatible server")
	}
	return nil
}

// Healthy returns an error if the Redis server cannot deliver scans, because it
// does not answer or has lost the consumer group.
func (w *Worker) Healthy(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()

	groups, err := w.rdb.XInfoGroups(ctx, w.stream).Result()
	if err != nil {
		return fmt.Errorf("reading consumer groups of %s: %w", w.stream, err)
	}
	if !slices.ContainsFunc(groups, func(g redis.XInfoGroup) bool { return g.Name == workerGroup }) {
		return fmt.Errorf("stream %s has no consumer group %s", w.stream, workerGroup)
	}
	return nil
}

// Active returns an error if one of the consumers has stopped reading the queue.
func (w *Worker) Active() error {
	for _, c := range w.consumers {
		last := c.heartbeat.Load()
		if last == nil {
			return errors.New("worker has not reached the queue yet")
		}
		if age := time.Since(*last); age > 3*c.leaseDuration {
			return fmt.Errorf("worker last reached the queue %s ago", age.Round(time.Second))
		}
	}
	return nil
}

// beat records that the consumer reached the queue: it read the stream, or it
// renewed the lease of a long scan.
func (c *consumer) beat() {
	now := time.Now()
	c.heartbeat.Store(&now)
}
