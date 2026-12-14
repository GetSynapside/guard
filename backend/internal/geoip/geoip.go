package geoip

import (
	"io"
	"log/slog"
	"net/netip"
	"strings"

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

// Service performs thread-safe, in-memory MaxMind GeoLite2 lookups.
type Service struct {
	countryReader *maxminddb.Reader
	asnReader     *maxminddb.Reader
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
		extraDCASNs: extra,
		logger:      logger,
	}

	if path := strings.TrimSpace(countryDBPath); path != "" {
		r, err := maxminddb.Open(path)
		if err != nil {
			logger.Warn("failed to open GeoLite2 Country DB; continuing without country enrichment", "path", path, "err", err)
		} else {
			svc.countryReader = r
			logger.Info("loaded GeoLite2 Country DB", "path", path)
		}
	}

	if path := strings.TrimSpace(asnDBPath); path != "" {
		r, err := maxminddb.Open(path)
		if err != nil {
			logger.Warn("failed to open GeoLite2 ASN DB; continuing without ASN enrichment", "path", path, "err", err)
		} else {
			svc.asnReader = r
			logger.Info("loaded GeoLite2 ASN DB", "path", path)
		}
	}

	return svc
}

// Close releases the underlying MMDB file descriptors.
func (s *Service) Close() error {
	var firstErr error
	if s.countryReader != nil {
		if err := s.countryReader.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.asnReader != nil {
		if err := s.asnReader.Close(); err != nil && firstErr == nil {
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
	return Status{
		CountryDBLoaded: s.countryReader != nil,
		ASNDBLoaded:     s.asnReader != nil,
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

	if s.countryReader != nil {
		var rec mmdbCountryRecord
		if err := s.countryReader.Lookup(ipSlice, &rec); err == nil {
			info.CountryCode = rec.Country.ISOCode
			if name, ok := rec.Country.Names["en"]; ok {
				info.CountryName = name
			}
		}
	}

	if s.asnReader != nil {
		var rec mmdbASNRecord
		if err := s.asnReader.Lookup(ipSlice, &rec); err == nil {
			info.ASN = rec.AutonomousSystemNumber
			info.ASOrg = rec.AutonomousSystemOrganization
			info.IsDatacenter = s.IsDatacenterASN(rec.AutonomousSystemNumber, rec.AutonomousSystemOrganization)
		}
	}

	return info
}

// IsDatacenterASN classifies whether an ASN or its organization belongs to a cloud/datacenter/hosting provider.
func (s *Service) IsDatacenterASN(asn uint32, org string) bool {
	if asn > 0 {
		if _, ok := knownDatacenterASNs[asn]; ok {
			return true
		}
		if s != nil {
			if _, ok := s.extraDCASNs[asn]; ok {
				return true
			}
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
