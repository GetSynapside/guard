package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/getSynapside/guard/backend/internal/storage"
)

// Config holds runtime configuration loaded exclusively from environment variables (and *_FILE / KMS secrets).
type Config struct {
	AppMode               string // "selfhosted" or "saas"
	ListenAddr            string // e.g. "127.0.0.1:8080"
	MetricsListenAddr     string // e.g. "127.0.0.1:9090" ("" or "off" disables)
	DatabaseURL           string
	DBTLS                 storage.TLSConfig
	AdminAPIKey           string
	BootstrapAgentKey     string // optional: used once on initial selfhosted bootstrap
	RetentionDays         int
	MaxDecompressed       int64
	SlowAnalyzerEnabled   bool
	SlowAnalyzerInterval  time.Duration
	SlowAnalyzerWindow    time.Duration
	SlowMinDistinctIPs    int
	SlowMinSuspiciousReqs   int
	GlobalMinTenants        int
	GoodBotsRefreshEnabled  bool
	GoodBotsRefreshInterval time.Duration
	GeoIPDataDir            string
	GeoIPCountryDBPath      string
	GeoIPASNDBPath          string
	GeoIPDatacenterASNs     []uint32
	GeoIPDatacenterRigor    float64
	MaxMindLicenseKey       string
	KMSMasterKey            []byte
}

// KMSSecretBox wraps AES-256-GCM encryption/decryption using the configured KMS master key.
type KMSSecretBox struct {
	masterKey []byte
}

func NewKMSSecretBox(masterKey []byte) *KMSSecretBox {
	if len(masterKey) != 32 {
		return nil
	}
	cp := make([]byte, 32)
	copy(cp, masterKey)
	return &KMSSecretBox{masterKey: cp}
}

func (b *KMSSecretBox) Encrypt(plaintext string) (string, error) {
	if b == nil || len(b.masterKey) != 32 {
		return "", fmt.Errorf("KMS master key not configured")
	}
	return EncryptSecret(plaintext, b.masterKey)
}

func (b *KMSSecretBox) Decrypt(encoded string) (string, error) {
	if b == nil || len(b.masterKey) != 32 {
		return "", fmt.Errorf("KMS master key not configured")
	}
	return DecryptSecret(encoded, b.masterKey)
}

func Load(logger *slog.Logger) (*Config, error) {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("APP_MODE")))
	if mode == "" {
		mode = "selfhosted"
	}
	if mode != "selfhosted" && mode != "saas" {
		return nil, fmt.Errorf("invalid APP_MODE %q (expected selfhosted or saas)", mode)
	}

	listenAddr := strings.TrimSpace(os.Getenv("LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8080"
	}

	metricsAddr := strings.TrimSpace(os.Getenv("METRICS_LISTEN_ADDR"))
	if metricsAddr == "" {
		metricsAddr = "127.0.0.1:9090"
	} else if strings.EqualFold(metricsAddr, "off") || strings.EqualFold(metricsAddr, "none") {
		metricsAddr = ""
	}

	masterKey, err := LoadKMSMasterKey()
	if err != nil {
		return nil, err
	}

	dbURL, err := ResolveSecret("DATABASE_URL", masterKey)
	if err != nil {
		return nil, err
	}
	if dbURL == "" {
		return nil, fmt.Errorf("DATABASE_URL is required")
	}

	adminKey, err := ResolveSecret("ADMIN_API_KEY", masterKey)
	if err != nil {
		return nil, err
	}
	if adminKey == "" {
		if mode == "saas" {
			return nil, fmt.Errorf("ADMIN_API_KEY is required in saas mode")
		}
		adminKey, err = randomHex(32)
		if err != nil {
			return nil, fmt.Errorf("failed to generate ephemeral admin key: %w", err)
		}
		logger.Warn("ADMIN_API_KEY not set; generated ephemeral instance-isolated key (set ADMIN_API_KEY in env for persistence)")
	}

	bootstrapKey, err := ResolveSecret("BOOTSTRAP_AGENT_KEY", masterKey)
	if err != nil {
		return nil, err
	}

	// 0 = indefinite retention (records kept until manually purged in Analytics/Data Management).
	retention := parseIntEnv("RETENTION_DAYS", 0, 0, 3650)

	slowEnabled := true
	if raw := strings.TrimSpace(os.Getenv("SLOW_ANALYZER_ENABLED")); raw != "" {
		if b, err := strconv.ParseBool(raw); err == nil {
			slowEnabled = b
		}
	}

	slowInterval := parseDurationEnv("SLOW_ANALYZER_INTERVAL", 2*time.Minute, 10*time.Second, 1*time.Hour)
	slowWindow := parseDurationEnv("SLOW_ANALYZER_WINDOW", 30*time.Minute, 1*time.Minute, 24*time.Hour)
	slowMinIPs := parseIntEnv("SLOW_ANALYZER_MIN_IPS", 5, 2, 10000)
	slowMinReqs := parseIntEnv("SLOW_ANALYZER_MIN_REQS", 30, 5, 1000000)
	globalMinTenants := parseIntEnv("GLOBAL_PROMOTE_MIN_TENANTS", 3, 2, 1000)

	requireMTLS := false
	if raw := strings.TrimSpace(os.Getenv("DB_REQUIRE_MTLS")); raw != "" {
		if b, err := strconv.ParseBool(raw); err == nil {
			requireMTLS = b
		}
	}

	goodBotsRefresh := false
	if raw := strings.TrimSpace(os.Getenv("GOOD_BOTS_REFRESH_ENABLED")); raw != "" {
		if b, err := strconv.ParseBool(raw); err == nil {
			goodBotsRefresh = b
		}
	}
	goodBotsInterval := parseDurationEnv("GOOD_BOTS_REFRESH_INTERVAL", 6*time.Hour, 15*time.Minute, 7*24*time.Hour)

	geoipDataDir := strings.TrimSpace(os.Getenv("GEOIP_DATA_DIR"))
	if geoipDataDir == "" {
		geoipDataDir = "/var/lib/guard/geoip"
	}
	geoipCountryPath := strings.TrimSpace(os.Getenv("GEOIP_COUNTRY_DB_PATH"))
	if geoipCountryPath == "" {
		geoipCountryPath = geoipDataDir + "/GeoLite2-Country.mmdb"
	}
	geoipASNPath := strings.TrimSpace(os.Getenv("GEOIP_ASN_DB_PATH"))
	if geoipASNPath == "" {
		geoipASNPath = geoipDataDir + "/GeoLite2-ASN.mmdb"
	}
	geoipDCASNs := parseUint32ListEnv("GEOIP_DATACENTER_ASNS")
	geoipDCRigor := parseFloatEnv("GEOIP_DATACENTER_RIGOR", 0.5, 0.1, 1.0)
	maxmindLicenseKey, err := ResolveSecret("MAXMIND_LICENSE_KEY", masterKey)
	if err != nil {
		return nil, err
	}

	return &Config{
		AppMode:           mode,
		ListenAddr:        listenAddr,
		MetricsListenAddr: metricsAddr,
		DatabaseURL:       dbURL,
		DBTLS: storage.TLSConfig{
			SSLMode:        strings.TrimSpace(os.Getenv("DB_SSL_MODE")),
			RootCertPath:   strings.TrimSpace(os.Getenv("DB_SSL_ROOT_CERT")),
			ClientCertPath: strings.TrimSpace(os.Getenv("DB_SSL_CERT")),
			ClientKeyPath:  strings.TrimSpace(os.Getenv("DB_SSL_KEY")),
			RequireMTLS:    requireMTLS,
		},
		AdminAPIKey:             adminKey,
		BootstrapAgentKey:       bootstrapKey,
		RetentionDays:           retention,
		MaxDecompressed:         2 << 20, // 2 MB gzip bomb protection
		SlowAnalyzerEnabled:     slowEnabled,
		SlowAnalyzerInterval:    slowInterval,
		SlowAnalyzerWindow:      slowWindow,
		SlowMinDistinctIPs:      slowMinIPs,
		SlowMinSuspiciousReqs:   slowMinReqs,
		GlobalMinTenants:        globalMinTenants,
		GoodBotsRefreshEnabled:  goodBotsRefresh,
		GoodBotsRefreshInterval: goodBotsInterval,
		GeoIPDataDir:            geoipDataDir,
		GeoIPCountryDBPath:      geoipCountryPath,
		GeoIPASNDBPath:          geoipASNPath,
		GeoIPDatacenterASNs:     geoipDCASNs,
		GeoIPDatacenterRigor:    geoipDCRigor,
		MaxMindLicenseKey:       maxmindLicenseKey,
		KMSMasterKey:            masterKey,
	}, nil
}

func parseIntEnv(key string, def, minVal, maxVal int) int {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= minVal && n <= maxVal {
			return n
		}
	}
	return def
}

func parseDurationEnv(key string, def, minVal, maxVal time.Duration) time.Duration {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d >= minVal && d <= maxVal {
			return d
		}
	}
	return def
}

func parseFloatEnv(key string, def, minVal, maxVal float64) float64 {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if f, err := strconv.ParseFloat(raw, 64); err == nil && f >= minVal && f <= maxVal {
			return f
		}
	}
	return def
}

func parseUint32ListEnv(key string) []uint32 {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]uint32, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(p), "AS"))
		if p == "" {
			continue
		}
		if v, err := strconv.ParseUint(p, 10, 32); err == nil && v > 0 {
			out = append(out, uint32(v))
		}
	}
	return out
}

func randomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
