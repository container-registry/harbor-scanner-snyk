// Package redisx builds the Redis client of the adapter.
package redisx

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"

	"github.com/redis/go-redis/v9"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
)

// errMalformedURL carries no detail on purpose. A reserved character in the
// password splits the URL in the wrong place, and the parser then quotes part
// of the password in its error.
var errMalformedURL = errors.New("invalid redis URL: malformed, or the credentials contain a reserved character that is not percent-encoded")

// NewClient returns a client for the Redis server or Sentinel group named by
// config.URL. It does not connect, but go-redis may resolve the host name. The
// supported forms are:
//
//	redis://user:password@host:port/db-number
//	redis+sentinel://user:password@host1:port1,host2:port2/monitor-name/db-number
//
// The rediss and rediss+sentinel schemes use TLS. For a single server, a pool
// setting in the query of the URL takes precedence over the one in config.
func NewClient(config etc.RedisPool) (*redis.Client, error) {
	configURL, err := url.Parse(string(config.URL))
	if err != nil {
		return nil, errMalformedURL
	}
	// An "@" after the host means that the credentials ended too early.
	if strings.Contains(configURL.Path+configURL.RawQuery+configURL.Fragment, "@") {
		return nil, errMalformedURL
	}

	switch configURL.Scheme {
	case "redis", "rediss":
		return newInstanceClient(configURL, config)
	case "redis+sentinel", "rediss+sentinel":
		return newSentinelClient(configURL, config)
	default:
		return nil, fmt.Errorf("invalid redis URL scheme: %s", configURL.Scheme)
	}
}

func newInstanceClient(configURL *url.URL, config etc.RedisPool) (*redis.Client, error) {
	// Harbor spells this option idle_timeout_seconds, which go-redis rejects.
	// Rename it in place: go-redis uses the last value of a repeated option.
	params := strings.Split(configURL.RawQuery, "&")
	for i, param := range params {
		key, value, _ := strings.Cut(param, "=")
		if name, err := url.QueryUnescape(key); err == nil && name == "idle_timeout_seconds" {
			params[i] = "idle_timeout=" + value
		}
	}
	configURL.RawQuery = strings.Join(params, "&")
	options, err := redis.ParseURL(configURL.String())
	if err != nil {
		return nil, fmt.Errorf("invalid redis URL: %w", err)
	}

	// Let the deadline of the caller bound each command.
	options.ContextTimeoutEnabled = true
	options.DialTimeout = cmp.Or(options.DialTimeout, config.ConnectionTimeout)
	options.ReadTimeout = cmp.Or(options.ReadTimeout, config.ReadTimeout)
	options.WriteTimeout = cmp.Or(options.WriteTimeout, config.WriteTimeout)
	options.MaxIdleConns = cmp.Or(options.MaxIdleConns, config.MaxIdle)
	options.MaxActiveConns = cmp.Or(options.MaxActiveConns, config.MaxActive)
	options.ConnMaxIdleTime = cmp.Or(options.ConnMaxIdleTime, config.IdleTimeout)
	options.OnConnect = logConnect

	// Log the parsed address, never the URL: it holds the password.
	slog.Debug("Using Redis", slog.String("addr", options.Addr), slog.Int("db", options.DB),
		slog.Bool("tls", options.TLSConfig != nil))
	return redis.NewClient(options), nil
}

func newSentinelClient(configURL *url.URL, config etc.RedisPool) (*redis.Client, error) {
	options, err := parseSentinelURL(configURL)
	if err != nil {
		return nil, fmt.Errorf("invalid redis sentinel URL: %w", err)
	}

	options.ContextTimeoutEnabled = true
	options.DialTimeout = config.ConnectionTimeout
	options.ReadTimeout = config.ReadTimeout
	options.WriteTimeout = config.WriteTimeout
	options.MaxIdleConns = config.MaxIdle
	options.MaxActiveConns = config.MaxActive
	options.ConnMaxIdleTime = config.IdleTimeout
	options.OnConnect = logConnect

	slog.Debug("Using Redis Sentinel", slog.Any("addrs", options.SentinelAddrs),
		slog.String("monitor", options.MasterName), slog.Int("db", options.DB),
		slog.Bool("tls", options.TLSConfig != nil))
	return redis.NewFailoverClient(options), nil
}

// parseSentinelURL reads the servers, credentials, database and TLS setting.
// The credentials are for the Redis servers, not for the Sentinels.
func parseSentinelURL(configURL *url.URL) (*redis.FailoverOptions, error) {
	monitor, db, hasDB := strings.Cut(strings.TrimPrefix(configURL.Path, "/"), "/")
	if monitor == "" {
		return nil, errors.New("no monitor name")
	}

	options := &redis.FailoverOptions{
		MasterName:    monitor,
		SentinelAddrs: strings.Split(configURL.Host, ","),
		Username:      configURL.User.Username(),
	}
	options.Password, _ = configURL.User.Password()

	if hasDB {
		number, err := strconv.Atoi(db)
		if err != nil || number < 0 {
			return nil, fmt.Errorf("invalid database number: %q", db)
		}
		options.DB = number
	}
	if configURL.Scheme == "rediss+sentinel" {
		options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return options, nil
}

func logConnect(_ context.Context, conn *redis.Conn) error {
	// The string form of a connection is its address and database number.
	slog.Debug("Connecting to Redis", slog.String("connection", conn.String()))
	return nil
}
