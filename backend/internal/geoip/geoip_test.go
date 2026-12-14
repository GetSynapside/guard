package geoip

import (
	"net/netip"
	"testing"
)

func TestIsDatacenterASN(t *testing.T) {
	svc := NewService("", "", []uint32{64512}, nil)
	defer svc.Close()

	tests := []struct {
		name string
		asn  uint32
		org  string
		want bool
	}{
		{"aws_known_asn", 16509, "AMAZON-02", true},
		{"hetzner_known_asn", 24940, "Hetzner Online GmbH", true},
		{"digitalocean_known_asn", 14061, "DIGITALOCEAN-ASN", true},
		{"extra_custom_asn", 64512, "Custom Cloud Corp", true},
		{"keyword_hosting", 99999, "Acme Cloud Hosting LLC", true},
		{"keyword_datacenter", 99998, "Super Data Center Ltd", true},
		{"residential_isp", 28573, "Claro NXT Telecomunicacoes Ltda", false},
		{"mobile_isp", 7922, "Comcast Cable Communications, LLC", false},
		{"empty", 0, "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := svc.IsDatacenterASN(tc.asn, tc.org); got != tc.want {
				t.Fatalf("IsDatacenterASN(%d, %q) = %v, want %v", tc.asn, tc.org, got, tc.want)
			}
		})
	}
}

func TestMissingDBsDegradeGracefully(t *testing.T) {
	svc := NewService("/nonexistent/GeoLite2-Country.mmdb", "/nonexistent/GeoLite2-ASN.mmdb", nil, nil)
	defer svc.Close()

	st := svc.Status()
	if st.CountryDBLoaded || st.ASNDBLoaded {
		t.Fatalf("expected no DBs loaded, got %+v", st)
	}

	info := svc.LookupString("8.8.8.8")
	if info.CountryCode != "" || info.ASN != 0 || info.IsDatacenter {
		t.Fatalf("expected empty info on missing DBs, got %+v", info)
	}

	if got := svc.Lookup(netip.MustParseAddr("127.0.0.1")); got != (Info{}) {
		t.Fatalf("expected empty info for loopback, got %+v", got)
	}
}
