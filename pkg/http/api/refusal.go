package api

import (
	"container/list"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	refusalLogInterval = time.Minute
	// maxRefusalSources bounds the memory of a RefusalLog.
	maxRefusalSources = 1024
)

// RefusalReason says why a request was refused. The values are log text, so
// they must be constants and never hold data of a request.
type RefusalReason string

const (
	RefusalAPIKey   RefusalReason = "missing or invalid API key"
	RefusalRegistry RefusalReason = "registry not allowed"
)

type refusalSource struct {
	addr   string
	reason RefusalReason
}

type refusalEntry struct {
	source     refusalSource
	loggedAt   time.Time
	suppressed uint64
}

// RefusalLog logs and counts refused requests. Each source address gets at most
// one line per reason and minute. The table of sources is bounded: when it is
// full, the source with the oldest line is forgotten.
type RefusalLog struct {
	mu      sync.Mutex
	sources map[refusalSource]*list.Element
	// byAge holds a *refusalEntry for each source, the oldest line first.
	byAge  *list.List
	totals map[RefusalReason]uint64
}

// NewRefusalLog returns an empty log.
func NewRefusalLog() *RefusalLog {
	return &RefusalLog{
		sources: map[refusalSource]*list.Element{},
		byAge:   list.New(),
		totals:  map[RefusalReason]uint64{},
	}
}

// Record counts a refusal of req and logs it when a line is due. The line has
// the route pattern in place of the path, and nothing from the headers or the
// body, because these can hold credentials.
func (l *RefusalLog) Record(req *http.Request, reason RefusalReason) {
	// The port changes with each connection.
	addr, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		addr = req.RemoteAddr
	}
	suppressed, due := l.count(refusalSource{addr, reason})
	if !due {
		return
	}
	slog.Warn("Refused request",
		slog.String("remote_addr", addr),
		// The caller chooses the method, and it can be very long.
		slog.String("method", fmt.Sprintf("%.16s", req.Method)),
		slog.String("route", req.Pattern),
		slog.String("reason", string(reason)),
		slog.Uint64("suppressed", suppressed),
	)
}

// count adds a refusal and reports whether a line is due. If so, it also returns
// the number of refusals since the last line of the source.
func (l *RefusalLog) count(source refusalSource) (suppressed uint64, due bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.totals[source.reason]++

	now := time.Now()
	if element, ok := l.sources[source]; ok {
		entry := element.Value.(*refusalEntry)
		if now.Sub(entry.loggedAt) < refusalLogInterval {
			entry.suppressed++
			return 0, false
		}
		suppressed = entry.suppressed
		entry.loggedAt, entry.suppressed = now, 0
		l.byAge.MoveToBack(element)
		return suppressed, true
	}

	if len(l.sources) >= maxRefusalSources {
		oldest := l.byAge.Remove(l.byAge.Front()).(*refusalEntry)
		delete(l.sources, oldest.source)
	}
	l.sources[source] = l.byAge.PushBack(&refusalEntry{source: source, loggedAt: now})
	return 0, true
}

// Totals returns the number of refusals per reason since the start, including
// those without a line.
func (l *RefusalLog) Totals() map[RefusalReason]uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return maps.Clone(l.totals)
}
