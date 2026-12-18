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

	botVerifier := botverify.NewVerifier(logger)
	if cfg.GoodBotsRefreshEnabled {
		go botVerifier.StartRefreshLoop(ctx, cfg.GoodBotsRefreshInterval)
	}
	engine := analyzer.NewEngine(decisionsSvc, store.ListRules, rec, logger)
	engine.SetBotVerifier(botVerifier)
	engine.SetGeoIP(geoipSvc, cfg.GeoIPDatacenterRigor)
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
	srv := api.NewServer(store, authenticator, pipeline, decisionsSvc, engine, rec, logger, defaultTenantID, cfg.MaxDecompressed)
	srv.SetAlertManager(alertStore, alertNotifier)
	srv.SetAnalyticsStore(store)
	srv.SetGeoIP(geoipSvc)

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
