package storage

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/getSynapside/guard/backend/internal/auth"
	"github.com/getSynapside/guard/backend/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TLSConfig configures PostgreSQL TLS / mTLS connections.
type TLSConfig struct {
	SSLMode        string
	RootCertPath   string
	ClientCertPath string
	ClientKeyPath  string
	RequireMTLS    bool
}

// BuildTLSConfig constructs a *tls.Config for PostgreSQL mTLS or TLS verification.
func BuildTLSConfig(serverName string, cfg TLSConfig) (*tls.Config, error) {
	if cfg.RequireMTLS {
		if cfg.SSLMode != "verify-full" {
			return nil, fmt.Errorf("mTLS requires DB_SSL_MODE=verify-full (got %q)", cfg.SSLMode)
		}
		if cfg.RootCertPath == "" || cfg.ClientCertPath == "" || cfg.ClientKeyPath == "" {
			return nil, fmt.Errorf("mTLS requires DB_SSL_ROOT_CERT, DB_SSL_CERT, and DB_SSL_KEY")
		}
	}

	if cfg.RootCertPath == "" && cfg.ClientCertPath == "" && cfg.ClientKeyPath == "" {
		return nil, nil
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: serverName,
	}

	if cfg.RootCertPath != "" {
		pemBytes, err := os.ReadFile(cfg.RootCertPath)
		if err != nil {
			return nil, fmt.Errorf("read DB_SSL_ROOT_CERT: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse DB_SSL_ROOT_CERT: no valid certificates found")
		}
		tlsCfg.RootCAs = pool
	}

	if cfg.ClientCertPath != "" || cfg.ClientKeyPath != "" {
		if cfg.ClientCertPath == "" || cfg.ClientKeyPath == "" {
			return nil, fmt.Errorf("both DB_SSL_CERT and DB_SSL_KEY must be set together")
		}
		cert, err := tls.LoadX509KeyPair(cfg.ClientCertPath, cfg.ClientKeyPath)
		if err != nil {
			return nil, fmt.Errorf("load client cert/key: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	return tlsCfg, nil
}

// Store wraps the PostgreSQL 18 connection pool.
type Store struct {
	Pool   *pgxpool.Pool
	Logger *slog.Logger
}

// Open connects to PostgreSQL, verifies connectivity, and runs embedded migrations.
func Open(ctx context.Context, databaseURL string, logger *slog.Logger) (*Store, error) {
	return OpenWithTLS(ctx, databaseURL, TLSConfig{}, logger)
}

// OpenWithTLS connects to PostgreSQL with explicit TLS/mTLS configuration.
func OpenWithTLS(ctx context.Context, databaseURL string, tlsOpts TLSConfig, logger *slog.Logger) (*Store, error) {
	poolCfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	if tlsCfg, err := BuildTLSConfig(poolCfg.ConnConfig.Host, tlsOpts); err != nil {
		return nil, err
	} else if tlsCfg != nil {
		poolCfg.ConnConfig.TLSConfig = tlsCfg
	}
	poolCfg.MaxConns = 16
	poolCfg.MinConns = 2
	poolCfg.MaxConnLifetime = 30 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	s := &Store{Pool: pool, Logger: logger}
	if err := s.Migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() {
	s.Pool.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	return s.Pool.Ping(ctx)
}

func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.Pool.Exec(ctx, migrations.InitSQL); err != nil {
		return fmt.Errorf("run 001_init.sql: %w", err)
	}
	if _, err := s.Pool.Exec(ctx, migrations.P1SQL); err != nil {
		return fmt.Errorf("run 002_p1_rules_alerts.sql: %w", err)
	}
	return nil
}

// BootstrapSelfHosted ensures a default tenant, built-in rules, and at least one agent exist.
// Returns the default tenant ID.
func (s *Store) BootstrapSelfHosted(ctx context.Context, bootstrapAgentKey string) (string, error) {
	var tenantID string
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO tenants (name, plan, use_global_feed, max_events_per_min)
		VALUES ('default', 'selfhosted', TRUE, 120000)
		ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name
		RETURNING id::text
	`).Scan(&tenantID)
	if err != nil {
		return "", fmt.Errorf("bootstrap default tenant: %w", err)
	}

	defaultRules := []struct {
		key         string
		dryRun      bool
		threshold   int
		windowSec   int
		banDuration int
		statusCode  int
	}{
		{"burst_404_scanner", false, 15, 60, 3600, 403},
		{"auth_bruteforce", false, 10, 60, 3600, 429},
		{"high_rate_ip", false, 120, 60, 1800, 429},
		{"bad_user_agent", false, 1, 60, 7200, 403},
		{"bad_url_probe", false, 1, 60, 7200, 403},
		{"layer2_subnet_24", false, 30, 1800, 3600, 403},
	}

	for _, r := range defaultRules {
		_, err := s.Pool.Exec(ctx, `
			INSERT INTO rules (tenant_id, rule_key, enabled, dry_run, threshold, window_sec, ban_duration_sec, status_code)
			VALUES ($1::uuid, $2, TRUE, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id, rule_key) DO NOTHING
		`, tenantID, r.key, r.dryRun, r.threshold, r.windowSec, r.banDuration, r.statusCode)
		if err != nil {
			return "", fmt.Errorf("seed rule %s: %w", r.key, err)
		}
	}

	var agentCount int
	if err := s.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM agents WHERE tenant_id = $1::uuid`, tenantID).Scan(&agentCount); err != nil {
		return "", fmt.Errorf("count agents: %w", err)
	}

	if agentCount == 0 {
		var rawKey, prefix, hash string
		if bootstrapAgentKey != "" {
			rawKey = bootstrapAgentKey
			if len(rawKey) >= 12 {
				prefix = rawKey[:12]
			} else {
				prefix = rawKey
			}
			hash = auth.HashKey(rawKey)
		} else {
			rawKey, prefix, hash, err = auth.GenerateAgentKey()
			if err != nil {
				return "", fmt.Errorf("generate bootstrap agent key: %w", err)
			}
			s.Logger.Info("created initial self-hosted agent (store this API key securely)", "agent_name", "coolify-local-01", "api_key_prefix", prefix)
		}

		_, err := s.Pool.Exec(ctx, `
			INSERT INTO agents (tenant_id, name, agent_type, api_key_hash, api_key_prefix)
			VALUES ($1::uuid, 'coolify-local-01', 'traefik', $2, $3)
			ON CONFLICT (api_key_hash) DO NOTHING
		`, tenantID, hash, prefix)
		if err != nil {
			return "", fmt.Errorf("seed initial agent: %w", err)
		}
		_ = rawKey // Never log the full secret key
	}

	return tenantID, nil
}
