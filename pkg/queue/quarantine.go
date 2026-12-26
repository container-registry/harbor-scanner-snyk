package queue

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/container-registry/harbor-scanner-snyk/pkg/harbor"
	"github.com/container-registry/harbor-scanner-snyk/pkg/job"
)

// quarantineRetention is how long the quarantine hash is kept after its last
// entry was added.
const quarantineRetention = 7 * 24 * time.Hour

// quarantineScript moves a delivery that no worker can process out of the
// stream, so that an operator can inspect it. The keys are the stream and the
// quarantine hash, the arguments the consumer group, the delivery, its record
// and the retention of the hash in milliseconds. A failed write of the record
// leaves the delivery in the stream, and the delivery ID as hash field prevents
// a second copy.
var quarantineScript = redis.NewScript(`
	if redis.call('XLEN', KEYS[1]) == 0 then return 0 end
	local entry = redis.call('XRANGE', KEYS[1], ARGV[2], ARGV[2], 'COUNT', 1)
	if #entry == 0 then return 0 end
	redis.call('HSET', KEYS[2], ARGV[2], ARGV[3])
	redis.call('PEXPIRE', KEYS[2], ARGV[4])
	redis.call('XACK', KEYS[1], ARGV[1], ARGV[2])
	redis.call('XDEL', KEYS[1], ARGV[2])
	return 1`)

// quarantinedDelivery is the record of a delivery in the quarantine hash. It
// must not hold the payload, which contains the sealed registry authorization.
type quarantinedDelivery struct {
	Reason string `json:"reason"`
	// Scan and Artifact are nil if the payload could not be decoded.
	Scan     *job.ScanJobKey  `json:"scan,omitempty"`
	Artifact *harbor.Artifact `json:"artifact,omitempty"`
}

func (c *consumer) quarantine(ctx context.Context, deliveryID string, delivery quarantinedDelivery) error {
	record, err := json.Marshal(delivery)
	if err != nil {
		return fmt.Errorf("encoding quarantine record: %w", err)
	}
	moved, err := quarantineScript.Run(ctx, c.rdb,
		[]string{c.stream, c.stream + ":quarantine"}, workerGroup, deliveryID, record,
		quarantineRetention.Milliseconds()).Int()
	if err != nil {
		return fmt.Errorf("quarantining delivery: %w", err)
	}
	if moved == 1 {
		slog.Error("Quarantined scan delivery", slog.String("delivery", deliveryID),
			slog.String("reason", delivery.Reason))
	}
	return nil
}
