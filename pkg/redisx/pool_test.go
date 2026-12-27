package redisx

import (
	"bytes"
	"context"
	"crypto/tls"
	"log/slog"
	"net/url"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/alicebob/miniredis/v2/server"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-snyk/pkg/etc"
)

func newTestClient(t *testing.T, config etc.RedisPool) *redis.Client {
	t.Helper()
	client, err := NewClient(config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// The addresses are IP literals because go-redis resolves a host name when it
// creates a client.
func TestNewClient_Options(t *testing.T) {
	config := etc.RedisPool{
		MaxActive: 7, MaxIdle: 3, IdleTimeout: time.Minute,
		ConnectionTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 4 * time.Second,
	}

	for _, rawURL := range []string{
		"rediss://harbor:s3cret@127.0.0.1:6380/2",
		"rediss+sentinel://harbor:s3cret@one:26379,two:26379/mymaster/2",
	} {
		t.Run(rawURL, func(t *testing.T) {
			config.URL = etc.Secret(rawURL)
			options := newTestClient(t, config).Options()
			assert.Equal(t, "harbor", options.Username)
			assert.Equal(t, "s3cret", options.Password)
			assert.Equal(t, 2, options.DB)
			assert.NotNil(t, options.TLSConfig)
			assert.True(t, options.ContextTimeoutEnabled)
			assert.Equal(t, 7, options.MaxActiveConns)
			assert.Equal(t, 3, options.MaxIdleConns)
			assert.Equal(t, time.Minute, options.ConnMaxIdleTime)
			assert.Equal(t, 2*time.Second, options.DialTimeout)
			assert.Equal(t, 3*time.Second, options.ReadTimeout)
			assert.Equal(t, 4*time.Second, options.WriteTimeout)
		})
	}

	t.Run("URL settings take precedence", func(t *testing.T) {
		config.URL = "redis://127.0.0.1:6379?idle_timeout_seconds=30&read_timeout=9s"
		options := newTestClient(t, config).Options()
		assert.Nil(t, options.TLSConfig)
		assert.Equal(t, 30*time.Second, options.ConnMaxIdleTime)
		assert.Equal(t, 9*time.Second, options.ReadTimeout)
		assert.Equal(t, 4*time.Second, options.WriteTimeout)
	})
}

// The credentials can hold the name of the option too.
func TestNewClient_RenamesOnlyTheTimeoutOption(t *testing.T) {
	const credentials = "idle_timeout_seconds=1:idle_timeout_seconds=a%2Fb%3Fc%40d"
	for query, expected := range map[string]time.Duration{
		"":                                 time.Minute,
		"?idle_timeout_seconds=30":         30 * time.Second,
		"?idle_timeout=20&read_timeout=9s": 20 * time.Second,
		"?read_timeout=9s&idle_timeout_seconds=30s": 30 * time.Second,
		// The last value counts, whichever way it is spelled.
		"?idle_timeout_seconds=30&idle_timeout=20":                20 * time.Second,
		"?idle_timeout=20&idle_timeout_seconds=30":                30 * time.Second,
		"?idle_timeout_seconds=30&db=2&idle_timeout=20":           20 * time.Second,
		"?idle%5Ftimeout_seconds=30&client_name=a%26idle_timeout": 30 * time.Second,
	} {
		options := newTestClient(t, etc.RedisPool{
			URL: etc.Secret("redis://" + credentials + "@127.0.0.1:6379/2" + query), IdleTimeout: time.Minute,
		}).Options()
		assert.Equal(t, "idle_timeout_seconds=1", options.Username, query)
		assert.Equal(t, "idle_timeout_seconds=a/b?c@d", options.Password, query)
		assert.Equal(t, 2, options.DB, query)
		assert.Equal(t, expected, options.ConnMaxIdleTime, query)
	}
}

func TestNewClient_InvalidURL(t *testing.T) {
	for rawURL, expected := range map[string]string{
		"https://redis:6379":                 "invalid redis URL scheme: https",
		"redis://redis:6379/X":               `invalid redis URL: redis: invalid database number: "X"`,
		"redis+sentinel://one:26379":         "invalid redis sentinel URL: no monitor name",
		"redis+sentinel://one:26379/":        "invalid redis sentinel URL: no monitor name",
		"redis+sentinel://one:26379/main/X":  `invalid redis sentinel URL: invalid database number: "X"`,
		"redis+sentinel://one:26379/main/-1": `invalid redis sentinel URL: invalid database number: "-1"`,
	} {
		_, err := NewClient(etc.RedisPool{URL: etc.Secret(rawURL)})
		assert.EqualError(t, err, expected, rawURL)
	}
}

func TestParseSentinelURL(t *testing.T) {
	addrs := []string{"one:26379", "two:26479"}
	for rawURL, expected := range map[string]*redis.FailoverOptions{
		"redis+sentinel://harbor:s3cret@one:26379,two:26479/mymaster/3": {
			Username: "harbor", Password: "s3cret", SentinelAddrs: addrs, MasterName: "mymaster", DB: 3,
		},
		"redis+sentinel://:s3cret@one:26379,two:26479/mymaster": {
			Password: "s3cret", SentinelAddrs: addrs, MasterName: "mymaster",
		},
		"rediss+sentinel://one:26379,two:26479/mymaster": {
			SentinelAddrs: addrs, MasterName: "mymaster", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	} {
		configURL, err := url.Parse(rawURL)
		require.NoError(t, err)
		options, err := parseSentinelURL(configURL)
		require.NoError(t, err)
		assert.Equal(t, expected, options, rawURL)
	}
}

// captureLogs records everything logged through slog at debug level.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return &logs
}

func TestCredentialsAreNotLogged(t *testing.T) {
	backend := miniredis.RunT(t)
	backend.RequireUserAuth("harbor", "s3cret")
	logs := captureLogs(t)

	client := newTestClient(t, etc.RedisPool{URL: etc.Secret("redis://harbor:s3cret@" + backend.Addr())})
	require.NoError(t, client.Ping(t.Context()).Err())
	newTestClient(t, etc.RedisPool{URL: "redis+sentinel://harbor:s3cret@one:26379/mymaster"})

	assert.Contains(t, logs.String(), "Connecting to Redis")
	assert.Contains(t, logs.String(), "Using Redis Sentinel")
	assert.NotContains(t, logs.String(), "s3cret")
	assert.NotContains(t, logs.String(), "harbor")
}

func TestCredentialsAreNotInErrors(t *testing.T) {
	logs := captureLogs(t)
	for _, rawURL := range []string{
		"redis://harbor:s3cret%zz@redis:6379",
		"redis://harbor:s3cret/x@redis:6379",
		"redis://harbor:1/s3cret@redis:6379",
		"redis://harbor:1?s3cret@redis:6379",
		"redis://harbor:1#s3cret@redis:6379",
		"redis+sentinel://harbor:1/main/s3cret@one:26379/mymaster",
		"harbor:s3cret@redis:6379",
		":s3cret@redis:6379",
		"redis://harbor:s3cret@redis:6379/X",
		"redis://harbor:s3cret@redis:6379?unknown_option=1",
		"redis://harbor:s3cret@redis:6379?idle_timeout_seconds=x",
		"redis://harbor:idle_timeout_seconds=s3cret@redis:6379?idle_timeout_seconds=x",
	} {
		_, err := NewClient(etc.RedisPool{URL: etc.Secret(rawURL)})
		require.Error(t, err, rawURL)
		assert.NotContains(t, err.Error(), "s3cret")
	}
	assert.Empty(t, logs.String())
}

func TestCommandHonorsCallerDeadline(t *testing.T) {
	backend := miniredis.RunT(t)
	client := newTestClient(t, etc.RedisPool{URL: etc.Secret("redis://" + backend.Addr())})
	require.NoError(t, client.Ping(t.Context()).Err())

	release := make(chan struct{})
	defer close(release)
	backend.Server().SetPreHook(func(_ *server.Peer, cmd string, _ ...string) bool {
		if cmd == "PING" {
			<-release
		}
		return false
	})

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.Ping(ctx).Err() }()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Redis ignored the caller deadline")
	}
}
