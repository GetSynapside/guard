package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/getSynapside/guard/backend/internal/geoip"
	"github.com/getSynapside/guard/backend/internal/storage"
)

// GeoIPSettingsStore persists runtime GeoIP/ASN settings.
type GeoIPSettingsStore interface {
	Get(ctx context.Context) (storage.GeoIPSettingsRecord, error)
	Save(ctx context.Context, input storage.UpdateGeoIPSettingsInput) (storage.GeoIPSettingsRecord, error)
	RecordSyncResult(ctx context.Context, syncErr error) error
}

// SetGeoIPSettingsManager attaches the runtime GeoIP settings store and reloadable GeoIP service.
func (s *Server) SetGeoIPSettingsManager(settingsStore GeoIPSettingsStore, svc *geoip.Service, envLicenseFallback string) {
	s.geoipSettings = settingsStore
	s.geoipSvc = svc
	s.maxmindEnvKey = strings.TrimSpace(envLicenseFallback)
}

type geoipSettingsResponse struct {
	storage.GeoIPSettingsRecord
	CountryDBLoaded bool   `json:"country_db_loaded"`
	ASNDBLoaded     bool   `json:"asn_db_loaded"`
	CountryDBPath   string `json:"country_db_path"`
	ASNDBPath       string `json:"asn_db_path"`
	UsingEnvKey     bool   `json:"using_env_key"`
}

type updateGeoIPSettingsRequest struct {
	Enabled              *bool    `json:"enabled"`
	LicenseKey           *string  `json:"license_key"`
	ClearLicenseKey      bool     `json:"clear_license_key"`
	DatacenterRigor      *float64 `json:"datacenter_rigor"`
	DatacenterASNs       *string  `json:"datacenter_asns"`
	RefreshIntervalHours *int     `json:"refresh_interval_hours"`
}

func (s *Server) buildGeoIPSettingsResponse(rec storage.GeoIPSettingsRecord) geoipSettingsResponse {
	var st geoip.Status
	var cPath, aPath string
	if s.geoipSvc != nil {
		st = s.geoipSvc.Status()
		cPath, aPath = s.geoipSvc.Paths()
	} else if s.geoip != nil {
		st = s.geoip.Status()
	}
	usingEnv := !rec.HasLicenseKey && s.maxmindEnvKey != ""
	if usingEnv {
		rec.HasLicenseKey = true
		rec.LicenseKeyMasked = "ENV key"
	}
	return geoipSettingsResponse{
		GeoIPSettingsRecord: rec,
		CountryDBLoaded:     st.CountryDBLoaded,
		ASNDBLoaded:         st.ASNDBLoaded,
		CountryDBPath:       cPath,
		ASNDBPath:           aPath,
		UsingEnvKey:         usingEnv,
	}
}

func (s *Server) handleAdminGetGeoIPSettings(w http.ResponseWriter, r *http.Request) {
	if s.geoipSettings == nil {
		writeJSON(w, http.StatusOK, s.buildGeoIPSettingsResponse(storage.DefaultGeoIPSettingsRecord()))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	rec, err := s.geoipSettings.Get(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load GeoIP settings")
		return
	}
	writeJSON(w, http.StatusOK, s.buildGeoIPSettingsResponse(rec))
}

func (s *Server) handleAdminUpdateGeoIPSettings(w http.ResponseWriter, r *http.Request) {
	if s.geoipSettings == nil {
		writeError(w, http.StatusServiceUnavailable, "GeoIP settings storage not configured")
		return
	}
	var req updateGeoIPSettingsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	rec, err := s.geoipSettings.Save(ctx, storage.UpdateGeoIPSettingsInput{
		Enabled:              req.Enabled,
		LicenseKey:           req.LicenseKey,
		ClearLicenseKey:      req.ClearLicenseKey,
		DatacenterRigor:      req.DatacenterRigor,
		DatacenterASNs:       req.DatacenterASNs,
		RefreshIntervalHours: req.RefreshIntervalHours,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Apply changes immediately in memory (no restart required).
	if s.geoipSvc != nil {
		s.geoipSvc.SetEnabled(rec.Enabled)
		s.geoipSvc.SetExtraDatacenterASNs(storage.ParseASNListString(rec.DatacenterASNs))
	}
	if s.engine != nil {
		s.engine.SetDatacenterRigor(rec.DatacenterRigor)
	}

	writeJSON(w, http.StatusOK, s.buildGeoIPSettingsResponse(rec))
}

func (s *Server) handleAdminSyncGeoIP(w http.ResponseWriter, r *http.Request) {
	if s.geoipSvc == nil || s.geoipSettings == nil {
		writeError(w, http.StatusServiceUnavailable, "GeoIP updater not configured")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()

	rec, err := s.geoipSettings.Get(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load GeoIP settings")
		return
	}

	licenseKey := strings.TrimSpace(rec.LicenseKey)
	if licenseKey == "" {
		licenseKey = s.maxmindEnvKey
	}
	if licenseKey == "" {
		writeError(w, http.StatusBadRequest, "MaxMind license key is not configured yet. Save a license key first.")
		return
	}

	syncErr := s.geoipSvc.DownloadAndReload(ctx, licenseKey)
	_ = s.geoipSettings.RecordSyncResult(ctx, syncErr)
	if syncErr != nil {
		writeError(w, http.StatusBadGateway, "GeoLite2 sync failed: "+syncErr.Error())
		return
	}

	s.geoipSvc.SetEnabled(rec.Enabled)
	s.geoipSvc.SetExtraDatacenterASNs(storage.ParseASNListString(rec.DatacenterASNs))
	if s.engine != nil {
		s.engine.SetDatacenterRigor(rec.DatacenterRigor)
	}

	updated, err := s.geoipSettings.Get(ctx)
	if err != nil {
		updated = rec
	}
	writeJSON(w, http.StatusOK, s.buildGeoIPSettingsResponse(updated))
}
