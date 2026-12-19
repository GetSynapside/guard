package migrations

import _ "embed"

//go:embed 001_init.sql
var InitSQL string

//go:embed 002_p1_rules_alerts.sql
var P1SQL string

//go:embed 003_p2_geoip_asn.sql
var P2GeoIPSQL string

//go:embed 004_p3_analytics.sql
var P3AnalyticsSQL string

//go:embed 005_geoip_settings.sql
var GeoIPSettingsSQL string

//go:embed 006_api_tokens.sql
var APITokensSQL string

//go:embed 007_export_links.sql
var ExportLinksSQL string
