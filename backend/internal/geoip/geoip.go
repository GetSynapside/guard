package geoip

import (
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"

	"github.com/oschwald/maxminddb-golang"
)

// Info holds GeoIP Country and ASN enrichment metadata for an IP address.
type Info struct {
	CountryCode  string `json:"country_code,omitempty"`
	CountryName  string `json:"country_name,omitempty"`
	ASN          uint32 `json:"asn,omitempty"`
	ASOrg        string `json:"as_org,omitempty"`
	IsDatacenter bool   `json:"is_datacenter,omitempty"`
}

// Status reports which MaxMind GeoLite2 databases are currently loaded.
type Status struct {
	CountryDBLoaded bool `json:"country_db_loaded"`
	ASNDBLoaded     bool `json:"asn_db_loaded"`
}

// Provider abstracts GeoIP/ASN lookups for testing and dependency injection.
type Provider interface {
	Lookup(ip netip.Addr) Info
	LookupString(rawIP string) Info
	Status() Status
}

// NoopProvider returns empty enrichment when GeoLite2 databases are not configured.
type NoopProvider struct{}

func (NoopProvider) Lookup(netip.Addr) Info     { return Info{} }
func (NoopProvider) LookupString(string) Info { return Info{} }
func (NoopProvider) Status() Status           { return Status{} }

// knownDatacenterASNs lists well-known public cloud, VPS, and hosting provider ASNs.
var knownDatacenterASNs = map[uint32]struct{}{
	16509:  {}, // Amazon AWS
	14618:  {}, // Amazon AWS
	15169:  {}, // Google Cloud
	396982: {}, // Google Cloud
	8075:   {}, // Microsoft Azure
	14061:  {}, // DigitalOcean
	24940:  {}, // Hetzner Online
	213230: {}, // Hetzner Cloud
	16276:  {}, // OVHcloud
	20473:  {}, // Vultr / Choopa
	63949:  {}, // Akamai / Linode
	31898:  {}, // Oracle Cloud
	45102:  {}, // Alibaba Cloud
	37963:  {}, // Alibaba Cloud
	45090:  {}, // Tencent Cloud
	132203: {}, // Tencent Cloud
	12876:  {}, // Scaleway
	51167:  {}, // Contabo
	40021:  {}, // Contabo
	8560:   {}, // IONOS / 1&1
	60781:  {}, // Leaseweb Netherlands
	28753:  {}, // Leaseweb Deutschland
	9009:   {}, // M247
	36352:  {}, // ColoCrossing
	53667:  {}, // FranTech / BuyVM
	29802:  {}, // HVC-AS / Hosting
	46562:  {}, // Performive / Total Server Solutions
	197540: {}, // netcup
	209:    {}, // CenturyLink / Lumen hosting ranges (wait: ISP too, omit if ambiguous)
}

func init() {
	// Keep only unambiguous cloud/hosting/datacenter ASNs.
	delete(knownDatacenterASNs, 209)
}

var datacenterOrgKeywords = []string{
	"amazon", "aws", "google cloud", "digitalocean", "hetzner", "ovh",
	"vultr", "choopa", "linode", "oracle cloud", "alibaba", "tencent",
	"scaleway", "contabo", "leaseweb", "datacenter", "data center",
	"hosting", "vps", "colocation", "colocrossing", "m247", "frantech",
	"buyvm", "rackspace", "softlayer", "kamatera", "upcloud", "netcup",
	"ionos", "hostinger", "hostgator", "bluehost", "linode",
}

type mmdbCountryRecord struct {
	Country struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
}

type mmdbASNRecord struct {
	AutonomousSystemNumber       uint32 `maxminddb:"autonomous_system_number"`
	AutonomousSystemOrganization string `maxminddb:"autonomous_system_organization"`
}

// Service performs thread-safe, in-memory MaxMind GeoLite2 lookups with hot-reload support.
type Service struct {
	mu            sync.RWMutex
	enabled       bool
	countryReader *maxminddb.Reader
	asnReader     *maxminddb.Reader
	countryDBPath string
	asnDBPath     string
	extraDCASNs   map[uint32]struct{}
	logger        *slog.Logger
}

// NewService opens optional GeoLite2 Country and ASN MMDB files.
// Missing or unreadable files are logged as warnings and degraded gracefully (fail-open).
func NewService(countryDBPath, asnDBPath string, extraDCASNs []uint32, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	extra := make(map[uint32]struct{}, len(extraDCASNs))
	for _, asn := range extraDCASNs {
		if asn > 0 {
			extra[asn] = struct{}{}
		}
	}

	svc := &Service{
		enabled:       true,
		countryDBPath: strings.TrimSpace(countryDBPath),
		asnDBPath:     strings.TrimSpace(asnDBPath),
		extraDCASNs:   extra,
		logger:        logger,
	}

	svc.Reload(svc.countryDBPath, svc.asnDBPath)
	return svc
}

// Reload opens the given Country and ASN MMDB paths and swaps the active readers atomically under lock.
// Missing or unreadable files do not wipe out an already-loaded reader when the path is empty;
// if a file fails to open, a warning is logged and that reader remains unchanged.
func (s *Service) Reload(countryDBPath, asnDBPath string) (countryErr, asnErr error) {
	if s == nil {
		return nil, nil
	}
	cPath := strings.TrimSpace(countryDBPath)
	aPath := strings.TrimSpace(asnDBPath)

	var newCountry, newASN *maxminddb.Reader
	if cPath != "" {
		r, err := maxminddb.Open(cPath)
		if err != nil {
			countryErr = err
			s.logger.Warn("failed to open GeoLite2 Country DB; continuing without country enrichment", "path", cPath, "err", err)
		} else {
			newCountry = r
			s.logger.Info("loaded GeoLite2 Country DB", "path", cPath)
		}
	}
	if aPath != "" {
		r, err := maxminddb.Open(aPath)
		if err != nil {
			asnErr = err
			s.logger.Warn("failed to open GeoLite2 ASN DB; continuing without ASN enrichment", "path", aPath, "err", err)
		} else {
			newASN = r
			s.logger.Info("loaded GeoLite2 ASN DB", "path", aPath)
		}
	}

	s.mu.Lock()
	var oldCountry, oldASN *maxminddb.Reader
	if newCountry != nil {
		oldCountry = s.countryReader
		s.countryReader = newCountry
		s.countryDBPath = cPath
	}
	if newASN != nil {
		oldASN = s.asnReader
		s.asnReader = newASN
		s.asnDBPath = aPath
	}
	s.mu.Unlock()

	if oldCountry != nil {
		_ = oldCountry.Close()
	}
	if oldASN != nil {
		_ = oldASN.Close()
	}
	return countryErr, asnErr
}

// SetEnabled enables or disables lookups at runtime without closing the loaded databases.
func (s *Service) SetEnabled(enabled bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.enabled = enabled
	s.mu.Unlock()
}

// SetExtraDatacenterASNs replaces the custom datacenter ASN list at runtime.
func (s *Service) SetExtraDatacenterASNs(asns []uint32) {
	if s == nil {
		return
	}
	extra := make(map[uint32]struct{}, len(asns))
	for _, asn := range asns {
		if asn > 0 {
			extra[asn] = struct{}{}
		}
	}
	s.mu.Lock()
	s.extraDCASNs = extra
	s.mu.Unlock()
}

// Paths returns the configured MMDB file paths.
func (s *Service) Paths() (countryPath, asnPath string) {
	if s == nil {
		return "", ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.countryDBPath, s.asnDBPath
}

// Close releases the underlying MMDB file descriptors.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	c := s.countryReader
	a := s.asnReader
	s.countryReader = nil
	s.asnReader = nil
	s.mu.Unlock()

	var firstErr error
	if c != nil {
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if a != nil {
		if err := a.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Status returns which MaxMind databases are loaded.
func (s *Service) Status() Status {
	if s == nil {
		return Status{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Status{
		CountryDBLoaded: s.enabled && s.countryReader != nil,
		ASNDBLoaded:     s.enabled && s.asnReader != nil,
	}
}

// LookupString parses rawIP and returns GeoIP/ASN enrichment.
func (s *Service) LookupString(rawIP string) Info {
	if s == nil {
		return Info{}
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return Info{}
	}
	return s.Lookup(addr)
}

// Lookup returns GeoIP/ASN enrichment for a parsed netip.Addr.
func (s *Service) Lookup(ip netip.Addr) Info {
	if s == nil || !ip.IsValid() {
		return Info{}
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return Info{}
	}

	var info Info
	ipSlice := ip.AsSlice()

	s.mu.RLock()
	if !s.enabled {
		s.mu.RUnlock()
		return Info{}
	}
	countryReader := s.countryReader
	asnReader := s.asnReader
	extraDC := s.extraDCASNs
	s.mu.RUnlock()

	if countryReader != nil {
		var rec mmdbCountryRecord
		if err := countryReader.Lookup(ipSlice, &rec); err == nil {
			info.CountryCode = rec.Country.ISOCode
			if name, ok := rec.Country.Names["en"]; ok {
				info.CountryName = name
			}
		}
	}

	if asnReader != nil {
		var rec mmdbASNRecord
		if err := asnReader.Lookup(ipSlice, &rec); err == nil {
			info.ASN = rec.AutonomousSystemNumber
			info.ASOrg = rec.AutonomousSystemOrganization
			info.IsDatacenter = isDatacenterASN(rec.AutonomousSystemNumber, rec.AutonomousSystemOrganization, extraDC)
		}
	}

	return info
}

// IsDatacenterASN classifies whether an ASN or its organization belongs to a cloud/datacenter/hosting provider.
func (s *Service) IsDatacenterASN(asn uint32, org string) bool {
	var extra map[uint32]struct{}
	if s != nil {
		s.mu.RLock()
		extra = s.extraDCASNs
		s.mu.RUnlock()
	}
	return isDatacenterASN(asn, org, extra)
}

func isDatacenterASN(asn uint32, org string, extraDC map[uint32]struct{}) bool {
	if asn > 0 {
		if _, ok := knownDatacenterASNs[asn]; ok {
			return true
		}
		if _, ok := extraDC[asn]; ok {
			return true
		}
	}
	if org != "" {
		lower := strings.ToLower(org)
		for _, kw := range datacenterOrgKeywords {
			if strings.Contains(lower, kw) {
				return true
			}
		}
	}
	return false
}
