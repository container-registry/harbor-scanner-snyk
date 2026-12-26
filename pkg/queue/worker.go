package queue

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
	"github.com/container-registry/harbor-scanner-snyk/pkg/persistence"
)

const cleanupInterval = 10 * time.Second

// cleanConsumersScript deletes the given consumer and those that have been idle
// for too long, which stopped replicas leave behind. It never deletes a consumer
// with pending deliveries, because Redis would forget them. The key is the
// stream. The arguments are the consumer group, the consumer and the idle limit
// in milliseconds.
var cleanConsumersScript = redis.NewScript(`
	for _, consumer in ipairs(redis.call('XINFO', 'CONSUMERS', KEYS[1], ARGV[1])) do
		local info = {}
		for i = 1, #consumer, 2 do info[consumer[i]] = consumer[i+1] end
		if info.pending == 0 and (info.name == ARGV[2] or info.idle > tonumber(ARGV[3])) then
			redis.call('XGROUP', 'DELCONSUMER', KEYS[1], ARGV[1], info.name)
		end
	end
	return 1`)

// Worker runs the queued scans.
type Worker struct {
	stream    string
	rdb       *redis.Client
	consumers []*consumer
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

// NewWorker returns a worker that runs up to config.WorkerConcurrency scans at a
// time, only from the given registries. Each of them can block one connection of rdb for a second.
func NewWorker(config etc.JobQueue, registries etc.Registry, rdb *redis.Client, store persistence.Store,
	scanner Scanner, encryptionKey [32]byte,
) *Worker {
	w := &Worker{stream: streamName(config.Namespace), rdb: rdb, cancel: func() {}}
	for range config.WorkerConcurrency {
		w.consumers = append(w.consumers, &consumer{
			stream: w.stream, name: newID(), rdb: rdb, store: store, scanner: scanner,
			registries: registries, encryptionKey: encryptionKey, leaseDuration: time.Minute,
		})
	}
	return w
}

// Start begins to process deliveries in the background. Call it only once.
func (w *Worker) Start(ctx context.Context) {
	ctx, w.cancel = context.WithCancel(ctx)
	for _, c := range w.consumers {
		w.wg.Go(func() { c.run(ctx) })
	}
}

// Stop cancels the active scans and waits for them to return. Their deliveries
// stay in the queue for another worker.
func (w *Worker) Stop() {
	w.cancel()
	w.wg.Wait()
}

// run processes deliveries until ctx is canceled.
func (c *consumer) run(ctx context.Context) {
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		c.cleanConsumers(cleanup, c.name)
	}()

	for ctx.Err() == nil {
		if _, err := c.ensureGroup(ctx); err == nil {
			break
		} else if ctx.Err() == nil {
			slog.Error("Creating scan consumer group", slog.Any("error", err))
		}
		waitRetry(ctx)
	}

	cursor := "0-0"
	var cleaned time.Time
	for ctx.Err() == nil {
		if time.Since(cleaned) >= cleanupInterval {
			c.cleanConsumers(ctx, "")
			cleaned = time.Now()
		}
		messages, err := c.next(ctx, &cursor)
		if err != nil {
			if !c.recoverMissingGroup(ctx, err) && ctx.Err() == nil {
				slog.Error("Reading scan delivery", slog.Any("error", err))
			}
			waitRetry(ctx)
			continue
		}
		c.beat()
		for _, msg := range messages {
			if ctx.Err() != nil {
				return
			}
			if err := c.process(ctx, msg); err != nil && ctx.Err() == nil {
				slog.Error("Scan delivery stays pending", slog.String("delivery", msg.ID), slog.Any("error", err))
			}
		}
	}
}

// next claims a delivery that its consumer has abandoned. If there is none, it
// waits up to a second for a new one. The cursor is the position of the claims.
func (c *consumer) next(ctx context.Context, cursor *string) ([]redis.XMessage, error) {
	messages, next, err := c.rdb.XAutoClaim(ctx, &redis.XAutoClaimArgs{
		Stream: c.stream, Group: workerGroup, Consumer: c.name,
		MinIdle: c.leaseDuration, Start: *cursor, Count: 1,
	}).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return nil, err
	}
	*cursor = cmp.Or(next, "0-0")
	if len(messages) > 0 {
		return messages, nil
	}

	streams, err := c.rdb.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group: workerGroup, Consumer: c.name, Streams: []string{c.stream, ">"}, Count: 1, Block: time.Second,
	}).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return streams[0].Messages, nil
}

// cleanConsumers is best effort: a consumer that is left behind does no harm.
func (c *consumer) cleanConsumers(ctx context.Context, name string) {
	_ = cleanConsumersScript.Run(ctx, c.rdb, []string{c.stream}, workerGroup, name,
		(2 * c.leaseDuration).Milliseconds()).Err()
}

// ensureGroup creates the consumer group if it is missing and reports whether
// it did. The group starts with the first delivery in the stream.
func (c *consumer) ensureGroup(ctx context.Context) (created bool, err error) {
	err = c.rdb.XGroupCreateMkStream(ctx, c.stream, workerGroup, "0").Err()
	if redis.HasErrorPrefix(err, "BUSYGROUP") {
		return false, nil
	}
	return err == nil, err
}

// recoverMissingGroup creates the consumer group again if cause says that the
// server lost it, and reports whether that was the cause. A Redis server without
// persistence loses the group in a restart.
func (c *consumer) recoverMissingGroup(ctx context.Context, cause error) bool {
	if !redis.HasErrorPrefix(cause, "NOGROUP") {
		return false
	}
	created, err := c.ensureGroup(ctx)
	if err != nil {
		// The loop tries again every second, so log only a new error.
		if ctx.Err() == nil && err.Error() != c.groupError {
			c.groupError = err.Error()
			slog.Error("Recreating scan consumer group", slog.Any("error", err))
		}
		return true
	}
	c.groupError = ""
	if created { // Another consumer can be faster.
		slog.Warn("Recreated scan consumer group that the Redis server lost", slog.String("stream", c.stream))
	}
	return true
}

// waitRetry waits a second, or until ctx is canceled.
func waitRetry(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
	}
}
