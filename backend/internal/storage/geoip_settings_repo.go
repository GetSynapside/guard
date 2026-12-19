package storage

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// GeoIPSettingsRecord represents the persisted GeoIP/ASN configuration.
type GeoIPSettingsRecord struct {
	Enabled              bool       `json:"enabled"`
	LicenseKey           string     `json:"-"`
	HasLicenseKey        bool       `json:"has_license_key"`
	LicenseKeyMasked     string     `json:"license_key_masked"`
	DatacenterRigor      float64    `json:"datacenter_rigor"`
	DatacenterASNs       string     `json:"datacenter_asns"`
	RefreshIntervalHours int        `json:"refresh_interval_hours"`
	LastSyncAt           *time.Time `json:"last_sync_at,omitempty"`
	LastError            string     `json:"last_error,omitempty"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

// UpdateGeoIPSettingsInput holds validated changes from the Admin API.
type UpdateGeoIPSettingsInput struct {
	Enabled              *bool
	LicenseKey           *string
	ClearLicenseKey      bool
	DatacenterRigor      *float64
	DatacenterASNs       *string
	RefreshIntervalHours *int
}

// GeoIPSettingsStorage persists global GeoIP/ASN settings with optional KMS encryption.
type GeoIPSettingsStorage struct {
	store   *Store
	box     SecretBox
	appMode string
}

func NewGeoIPSettingsStorage(store *Store, box SecretBox, appMode string) *GeoIPSettingsStorage {
	return &GeoIPSettingsStorage{
		store:   store,
		box:     box,
		appMode: appMode,
	}
}

func DefaultGeoIPSettingsRecord() GeoIPSettingsRecord {
	return GeoIPSettingsRecord{
		Enabled:              true,
		DatacenterRigor:      0.5,
		DatacenterASNs:       "",
		RefreshIntervalHours: 168, // 7 days
	}
}

func (g *GeoIPSettingsStorage) Get(ctx context.Context) (GeoIPSettingsRecord, error) {
	def := DefaultGeoIPSettingsRecord()
	var (
		rec       GeoIPSettingsRecord
		rawSecret string
		lastErr   *string
	)
	err := g.store.Pool.QueryRow(ctx, `
		SELECT enabled, maxmind_license_key, license_key_masked, datacenter_rigor,
		       datacenter_asns, refresh_interval_hours, last_sync_at, last_error, updated_at
		FROM geoip_settings
		WHERE id = 1
	`).Scan(
		&rec.Enabled,
		&rawSecret,
		&rec.LicenseKeyMasked,
		&rec.DatacenterRigor,
		&rec.DatacenterASNs,
		&rec.RefreshIntervalHours,
		&rec.LastSyncAt,
		&lastErr,
		&rec.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return def, nil
	}
	if err != nil {
		return def, err
	}
	if lastErr != nil {
		rec.LastError = *lastErr
	}
	if rawSecret != "" {
		rec.HasLicenseKey = true
		if g.box != nil {
			dec, decErr := g.box.Decrypt(rawSecret)
			if decErr == nil {
				rec.LicenseKey = dec
			} else {
				// Fallback in case the key was previously stored before KMS was enabled.
				rec.LicenseKey = rawSecret
			}
		} else {
			rec.LicenseKey = rawSecret
		}
		if rec.LicenseKeyMasked == "" {
			rec.LicenseKeyMasked = maskLicenseKey(rec.LicenseKey)
		}
	}
	if rec.DatacenterRigor < 0.1 || rec.DatacenterRigor > 1.0 {
		rec.DatacenterRigor = 0.5
	}
	if rec.RefreshIntervalHours < 1 || rec.RefreshIntervalHours > 720 {
		rec.RefreshIntervalHours = 168
	}
	return rec, nil
}

func (g *GeoIPSettingsStorage) Save(ctx context.Context, input UpdateGeoIPSettingsInput) (GeoIPSettingsRecord, error) {
	current, err := g.Get(ctx)
	if err != nil {
		return current, err
	}

	if input.Enabled != nil {
		current.Enabled = *input.Enabled
	}
	if input.DatacenterRigor != nil {
		r := *input.DatacenterRigor
		if r < 0.1 || r > 1.0 {
			return current, errors.New("datacenter_rigor must be between 0.1 and 1.0")
		}
		current.DatacenterRigor = r
	}
	if input.DatacenterASNs != nil {
		current.DatacenterASNs = normalizeASNListString(*input.DatacenterASNs)
	}
	if input.RefreshIntervalHours != nil {
		h := *input.RefreshIntervalHours
		if h < 1 || h > 720 {
			return current, errors.New("refresh_interval_hours must be between 1 and 720")
		}
		current.RefreshIntervalHours = h
	}

	licenseKey := current.LicenseKey
	masked := current.LicenseKeyMasked
	if input.ClearLicenseKey {
		licenseKey = ""
		masked = ""
	} else if input.LicenseKey != nil {
		trimmed := strings.TrimSpace(*input.LicenseKey)
		if trimmed != "" {
			licenseKey = trimmed
			masked = maskLicenseKey(trimmed)
		}
	}

	storedSecret := ""
	if licenseKey != "" {
		storedSecret = licenseKey
		if g.box != nil {
			storedSecret, err = g.box.Encrypt(licenseKey)
			if err != nil {
				return current, fmt.Errorf("encrypt maxmind license key: %w", err)
			}
		} else if g.appMode == "saas" {
			return current, errors.New("KMS_MASTER_KEY is required to store MaxMind license key in saas mode")
		} else if g.store.Logger != nil {
			g.store.Logger.Warn("storing MaxMind license key without KMS_MASTER_KEY encryption (selfhosted mode)")
		}
	}

	_, err = g.store.Pool.Exec(ctx, `
		INSERT INTO geoip_settings (
			id, enabled, maxmind_license_key, license_key_masked,
			datacenter_rigor, datacenter_asns, refresh_interval_hours, updated_at
		)
		VALUES (1, $1, $2, $3, $4, $5, $6, NOW())
		ON CONFLICT (id) DO UPDATE SET
			enabled                = EXCLUDED.enabled,
			maxmind_license_key    = EXCLUDED.maxmind_license_key,
			license_key_masked     = EXCLUDED.license_key_masked,
			datacenter_rigor       = EXCLUDED.datacenter_rigor,
			datacenter_asns        = EXCLUDED.datacenter_asns,
			refresh_interval_hours = EXCLUDED.refresh_interval_hours,
			updated_at             = NOW()
	`, current.Enabled, storedSecret, masked, current.DatacenterRigor, current.DatacenterASNs, current.RefreshIntervalHours)
	if err != nil {
		return current, err
	}
	return g.Get(ctx)
}

func (g *GeoIPSettingsStorage) RecordSyncResult(ctx context.Context, syncErr error) error {
	if syncErr == nil {
		_, err := g.store.Pool.Exec(ctx, `
			INSERT INTO geoip_settings (id, last_sync_at, last_error, updated_at)
			VALUES (1, NOW(), NULL, NOW())
			ON CONFLICT (id) DO UPDATE SET
				last_sync_at = NOW(),
				last_error   = NULL,
				updated_at   = NOW()
		`)
		return err
	}
	msg := syncErr.Error()
	if len(msg) > 500 {
		msg = msg[:500]
	}
	_, err := g.store.Pool.Exec(ctx, `
		INSERT INTO geoip_settings (id, last_error, updated_at)
		VALUES (1, $1, NOW())
		ON CONFLICT (id) DO UPDATE SET
			last_error = EXCLUDED.last_error,
			updated_at = NOW()
	`, msg)
	return err
}

func ParseASNListString(raw string) []uint32 {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	seen := make(map[uint32]struct{}, len(parts))
	out := make([]uint32, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(p), "AS"))
		if p == "" {
			continue
		}
		if v, err := strconv.ParseUint(p, 10, 32); err == nil && v > 0 {
			u := uint32(v)
			if _, ok := seen[u]; !ok {
				seen[u] = struct{}{}
				out = append(out, u)
			}
		}
	}
	return out
}

func normalizeASNListString(raw string) string {
	asns := ParseASNListString(raw)
	if len(asns) == 0 {
		return ""
	}
	parts := make([]string, len(asns))
	for i, a := range asns {
		parts[i] = strconv.FormatUint(uint64(a), 10)
	}
	return strings.Join(parts, ",")
}

func maskLicenseKey(key string) string {
	k := strings.TrimSpace(key)
	if k == "" {
		return ""
	}
	if len(k) <= 4 {
		return "••••"
	}
	return "••••" + k[len(k)-4:]
}
