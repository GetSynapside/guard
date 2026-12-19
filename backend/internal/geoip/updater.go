package geoip

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultDownloadBaseURL = "https://download.maxmind.com/app/geoip_download"
	maxArchiveBytes        = 150 << 20 // 150 MB safety cap per edition
)

// DownloadOptions controls where and how GeoLite2 MMDB editions are fetched.
type DownloadOptions struct {
	BaseURL    string
	HTTPClient *http.Client
}

// DownloadAndReload fetches GeoLite2-Country and GeoLite2-ASN tar.gz archives directly from MaxMind,
// extracts their .mmdb files atomically into the configured paths, and hot-reloads the Service.
func (s *Service) DownloadAndReload(ctx context.Context, licenseKey string, opts ...DownloadOptions) error {
	key := strings.TrimSpace(licenseKey)
	if key == "" {
		return errors.New("MaxMind license key is required")
	}

	var opt DownloadOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	baseURL := strings.TrimSpace(opt.BaseURL)
	if baseURL == "" {
		baseURL = defaultDownloadBaseURL
	}
	client := opt.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 90 * time.Second}
	}

	countryPath, asnPath := s.Paths()
	if countryPath == "" {
		countryPath = "/var/lib/guard/geoip/GeoLite2-Country.mmdb"
	}
	if asnPath == "" {
		asnPath = "/var/lib/guard/geoip/GeoLite2-ASN.mmdb"
	}

	if err := downloadEditionMMDB(ctx, client, baseURL, key, "GeoLite2-Country", countryPath); err != nil {
		return fmt.Errorf("GeoLite2-Country: %w", err)
	}
	if err := downloadEditionMMDB(ctx, client, baseURL, key, "GeoLite2-ASN", asnPath); err != nil {
		return fmt.Errorf("GeoLite2-ASN: %w", err)
	}

	cErr, aErr := s.Reload(countryPath, asnPath)
	if cErr != nil {
		return fmt.Errorf("reload GeoLite2-Country: %w", cErr)
	}
	if aErr != nil {
		return fmt.Errorf("reload GeoLite2-ASN: %w", aErr)
	}
	return nil
}

func downloadEditionMMDB(ctx context.Context, client *http.Client, baseURL, licenseKey, editionID, destPath string) error {
	u, err := url.Parse(baseURL)
	if err != nil {
		return fmt.Errorf("invalid download URL: %w", err)
	}
	q := u.Query()
	q.Set("edition_id", editionID)
	q.Set("license_key", licenseKey)
	q.Set("suffix", "tar.gz")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Synapside-Guard/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodySnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		msg := strings.TrimSpace(string(bodySnippet))
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("MaxMind HTTP %d: %s", resp.StatusCode, msg)
	}

	limited := io.LimitReader(resp.Body, maxArchiveBytes)
	gzr, err := gzip.NewReader(limited)
	if err != nil {
		return fmt.Errorf("invalid gzip response: %w", err)
	}
	defer gzr.Close()

	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return fmt.Errorf("create geoip directory: %w", err)
	}

	tr := tar.NewReader(gzr)
	expectedSuffix := editionID + ".mmdb"
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := filepath.Base(hdr.Name)
		if !strings.EqualFold(base, expectedSuffix) && !strings.HasSuffix(strings.ToLower(base), ".mmdb") {
			continue
		}

		tmpFile, err := os.CreateTemp(filepath.Dir(destPath), "."+editionID+"-*.tmp")
		if err != nil {
			return fmt.Errorf("create temp file: %w", err)
		}
		tmpPath := tmpFile.Name()
		if _, err := io.Copy(tmpFile, io.LimitReader(tr, maxArchiveBytes)); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return fmt.Errorf("extract mmdb: %w", err)
		}
		if err := tmpFile.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("close temp file: %w", err)
		}
		if err := os.Chmod(tmpPath, 0o644); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("chmod temp file: %w", err)
		}
		if err := os.Rename(tmpPath, destPath); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("replace mmdb: %w", err)
		}
		return nil
	}

	return fmt.Errorf("archive did not contain %s", expectedSuffix)
}
