package migrations

import _ "embed"

//go:embed 001_init.sql
var InitSQL string

//go:embed 002_p1_rules_alerts.sql
var P1SQL string
