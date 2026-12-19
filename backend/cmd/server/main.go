package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/getSynapside/guard/backend/internal/alerts"
	"github.com/getSynapside/guard/backend/internal/analyzer"
	"github.com/getSynapside/guard/backend/internal/api"
	"github.com/getSynapside/guard/backend/internal/auth"
	"github.com/getSynapside/guard/backend/internal/botverify"
	"github.com/getSynapside/guard/backend/internal/config"
	"github.com/getSynapside/guard/backend/internal/decisions"
	"github.com/getSynapside/guard/backend/internal/geoip"
	"github.com/getSynapside/guard/backend/internal/ingest"
	"github.com/getSynapside/guard/backend/internal/metrics"
	"github.com/getSynapside/guard/backend/internal/storage"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(logger)
	if err != nil {
		logger.Error("config load failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := storage.OpenWithTLS(ctx, cfg.DatabaseURL, cfg.DBTLS, logger)
	if err != nil {
		logger.Error("database initialization failed", "err", err)
		os.Exit(1)
	}
	defer store.Close()

	if err := store.EnsurePartitions(ctx, cfg.RetentionDays); err != nil {
		logger.Error("partition initialization failed", "err", err)
		os.Exit(1)
	}
	go store.StartPartitionMaintainer(ctx, cfg.RetentionDays)

	defaultTenantID := ""
	if cfg.AppMode == "selfhosted" {
		defaultTenantID, err = store.BootstrapSelfHosted(ctx, cfg.BootstrapAgentKey)
		if err != nil {
			logger.Error("selfhosted bootstrap failed", "err", err)
			os.Exit(1)
		}
	}

	var rec metrics.Recorder = metrics.NoopRecorder{}
	var metricsServer *http.Server
	if cfg.MetricsListenAddr != "" {
		promRec := metrics.NewPrometheusRecorder()
		rec = promRec
		metricsServer = &http.Server{
			Addr:              cfg.MetricsListenAddr,
			Handler:           promRec.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
		}
		go func() {
			logger.Info("prometheus metrics listener started", "addr", cfg.MetricsListenAddr)
			if err := metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Warn("metrics server error", "err", err)
			}
		}()
	}

	decisionsSvc := decisions.NewService(store, logger)
	var alertSecretBox storage.SecretBox
	if box := config.NewKMSSecretBox(cfg.KMSMasterKey); box != nil {
		alertSecretBox = box
	}
	alertStore := storage.NewAlertStorage(store, alertSecretBox, cfg.AppMode)
	alertNotifier := alerts.NewNotifier(alertStore, nil, logger)
	decisionsSvc.SetNotifier(alertNotifier)
	go alertNotifier.Run(ctx)

	geoipSvc := geoip.NewService(cfg.GeoIPCountryDBPath, cfg.GeoIPASNDBPath, cfg.GeoIPDatacenterASNs, logger)
	defer geoipSvc.Close()

	geoipSettingsStore := storage.NewGeoIPSettingsStorage(store, alertSecretBox, cfg.AppMode)
	effectiveDCRigor := cfg.GeoIPDatacenterRigor
	if rec, err := geoipSettingsStore.Get(ctx); err != nil {
		logger.Warn("failed to load geoip_settings from DB; using defaults", "err", err)
	} else {
		geoipSvc.SetEnabled(rec.Enabled)
		if asns := storage.ParseASNListString(rec.DatacenterASNs); len(asns) > 0 {
			geoipSvc.SetExtraDatacenterASNs(asns)
		}
		if rec.DatacenterRigor >= 0.1 && rec.DatacenterRigor <= 1.0 {
			effectiveDCRigor = rec.DatacenterRigor
		}
		// Auto-download on startup if enabled, a license key is available, and DBs are missing.
		st := geoipSvc.Status()
		startupKey := rec.LicenseKey
		if startupKey == "" {
			startupKey = cfg.MaxMindLicenseKey
		}
		if rec.Enabled && startupKey != "" && (!st.CountryDBLoaded || !st.ASNDBLoaded) {
			go func(key string) {
				syncCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				defer cancel()
				logger.Info("GeoLite2 databases missing; starting automatic download from MaxMind")
				err := geoipSvc.DownloadAndReload(syncCtx, key)
				_ = geoipSettingsStore.RecordSyncResult(syncCtx, err)
				if err != nil {
					logger.Warn("automatic GeoLite2 download failed", "err", err)
				} else {
					logger.Info("automatic GeoLite2 download completed")
				}
			}(startupKey)
		}
	}

	// Periodic background GeoLite2 refresh loop.
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				rec, err := geoipSettingsStore.Get(ctx)
				if err != nil || !rec.Enabled {
					continue
				}
				key := rec.LicenseKey
				if key == "" {
					key = cfg.MaxMindLicenseKey
				}
				if key == "" {
					continue
				}
				interval := time.Duration(rec.RefreshIntervalHours) * time.Hour
				if interval < time.Hour {
					interval = 168 * time.Hour
				}
				st := geoipSvc.Status()
				needsSync := !st.CountryDBLoaded || !st.ASNDBLoaded || rec.LastSyncAt == nil || time.Since(*rec.LastSyncAt) >= interval
				if !needsSync {
					continue
				}
				syncCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				err = geoipSvc.DownloadAndReload(syncCtx, key)
				_ = geoipSettingsStore.RecordSyncResult(syncCtx, err)
				cancel()
				if err != nil {
					logger.Warn("scheduled GeoLite2 refresh failed", "err", err)
				} else {
					logger.Info("scheduled GeoLite2 refresh completed")
				}
			}
		}
	}()

	botVerifier := botverify.NewVerifier(logger)
	if cfg.GoodBotsRefreshEnabled {
		go botVerifier.StartRefreshLoop(ctx, cfg.GoodBotsRefreshInterval)
	}
	engine := analyzer.NewEngine(decisionsSvc, store.ListRules, rec, logger)
	engine.SetBotVerifier(botVerifier)
	engine.SetGeoIP(geoipSvc, effectiveDCRigor)
	go engine.StartEvictionLoop(ctx)

	var slowAnalyzer analyzer.SlowAnalyzer = analyzer.NoopSlowAnalyzer{}
	if cfg.SlowAnalyzerEnabled {
		slowAnalyzer = analyzer.NewSQLSlowAnalyzer(store, decisionsSvc, store.ListRules, rec, logger, analyzer.SlowConfig{
			AppMode:           cfg.AppMode,
			Interval:          cfg.SlowAnalyzerInterval,
			Window:            cfg.SlowAnalyzerWindow,
			MinDistinctIPs:    cfg.SlowMinDistinctIPs,
			MinSuspiciousReqs: cfg.SlowMinSuspiciousReqs,
			GlobalMinTenants:  cfg.GlobalMinTenants,
		})
	}
	go slowAnalyzer.Run(ctx)

	pipeline := ingest.NewPipeline(engine, store, rec, logger)
	pipeline.SetGeoIP(geoipSvc)
	pipeline.Start(ctx)

	authenticator := auth.NewAuthenticator(cfg.AdminAPIKey, store.LookupAgentByHash)
	authenticator.SetTokenLookup(store.LookupAPITokenByHash)
	srv := api.NewServer(store, authenticator, pipeline, decisionsSvc, engine, rec, logger, defaultTenantID, cfg.MaxDecompressed)
	srv.SetAlertManager(alertStore, alertNotifier)
	srv.SetAnalyticsStore(store)
	srv.SetAPITokenStore(store)
	srv.SetExportStore(store)
	srv.SetExportLinkStore(store)
	srv.SetGeoIP(geoipSvc)
	srv.SetGeoIPSettingsManager(geoipSettingsStore, geoipSvc, cfg.MaxMindLicenseKey)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		logger.Info("synapside guard backend listening", "addr", cfg.ListenAddr, "mode", cfg.AppMode)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down gracefully")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	if metricsServer != nil {
		_ = metricsServer.Shutdown(shutdownCtx)
	}
	pipeline.Wait()
	logger.Info("shutdown complete")
}
