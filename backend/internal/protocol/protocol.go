package protocol

import "time"

// EventBatch matches plugin/protocol.go for POST /v1/events.
type EventBatch struct {
	AgentID      string            `json:"agent_id"`
	AgentType    string            `json:"agent_type"`
	WindowStart  int64             `json:"window_start"`
	WindowSec    int               `json:"window_sec"`
	DroppedLocal uint64            `json:"dropped_local"`
	Events       []AggregatedEvent `json:"events"`
}

type AggregatedEvent struct {
	IP       string `json:"ip"`
	Host     string `json:"host"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	UA       string `json:"ua"`
	Status   int    `json:"status"`
	Count    int    `json:"count"`
	AvgDurMs int    `json:"avg_dur_ms"`
	Blocked  bool   `json:"blocked"`
	RuleHint string `json:"rule_hint,omitempty"`
}

// DecisionsResponse matches plugin/protocol.go for GET /v1/decisions.
type DecisionsResponse struct {
	NextCursor    int64            `json:"next_cursor"`
	Reset         bool             `json:"reset"`
	HasMore       bool             `json:"has_more"`
	ServerTime    int64            `json:"server_time"`
	Changes       []DecisionChange `json:"changes"`
	AllowlistHash string           `json:"allowlist_hash,omitempty"`
	Allowlist     []AllowlistEntry `json:"allowlist"`
	PoliciesHash  string           `json:"policies_hash,omitempty"`
	Policies      []RoutePolicy    `json:"policies"`
}

// RoutePolicy matches plugin/protocol.go for syncing scoped burst/exclusion policies.
type RoutePolicy struct {
	ID                  string   `json:"id"`
	Hosts               []string `json:"hosts,omitempty"`
	Methods             []string `json:"methods,omitempty"`
	PathPrefixes        []string `json:"path_prefixes,omitempty"`
	ExcludePathPrefixes []string `json:"exclude_path_prefixes,omitempty"`
	BurstLimit          int      `json:"burst_limit,omitempty"`
	BurstWindowSec      int      `json:"burst_window_sec,omitempty"`
}

// AllowlistEntry matches plugin/protocol.go for syncing system and tenant allowlist targets.
type AllowlistEntry struct {
	TargetType string `json:"target_type"`
	Target     string `json:"target"`
}

type DecisionChange struct {
	Rev        int64  `json:"rev"`
	Action     string `json:"action"`
	Scope      string `json:"scope"`
	TargetType string `json:"target_type"`
	Target     string `json:"target"`
	StatusCode int    `json:"status_code"`
	ExpiresAt  int64  `json:"expires_at"`
}

// --- Admin API DTOs (consumed by Rails BFF Dashboard) ---

type OverviewStats struct {
	Window              string             `json:"window"`
	From                time.Time          `json:"from"`
	To                  time.Time          `json:"to"`
	BucketSec           int                `json:"bucket_sec"`
	TotalRequests       int64              `json:"total_requests"`
	BlockedRequests     int64              `json:"blocked_requests"`
	PrevTotalRequests   int64              `json:"prev_total_requests"`
	PrevBlockedRequests int64              `json:"prev_blocked_requests"`
	AvgLatencyMs        float64            `json:"avg_latency_ms"`
	UniqueIPs           int64              `json:"unique_ips"`
	ActiveBans          int64              `json:"active_bans"`
	DryRunHits          int64              `json:"dry_run_hits"`
	ActiveAgents        int64              `json:"active_agents"`
	GeoIPEnabled        bool               `json:"geoip_enabled"`
	Timeseries          []TimeseriesBucket `json:"timeseries"`
	TopBlockedIPs       []TopCounter       `json:"top_blocked_ips"`
	TopCountries        []TopCounter       `json:"top_countries,omitempty"`
	TopPaths            []TopCounter       `json:"top_paths"`
	RecentDecisions     []DecisionItem     `json:"recent_decisions"`
}

type TimeseriesBucket struct {
	TS           time.Time `json:"ts"`
	Total        int64     `json:"total"`
	Allowed      int64     `json:"allowed"`
	Blocked      int64     `json:"blocked"`
	Status4xx    int64     `json:"status_4xx"`
	Status5xx    int64     `json:"status_5xx"`
	AvgDurMs     float64   `json:"avg_dur_ms"`
	UniqueIPs    int64     `json:"unique_ips"`
	BansCreated  int64     `json:"bans_created"`
	ShadowHits   int64     `json:"shadow_hits"`
	OnlineAgents int64     `json:"online_agents"`
}

type TopCounter struct {
	Key          string `json:"key"`
	Count        int64  `json:"count"`
	CountryCode  string `json:"country_code,omitempty"`
	ASN          uint32 `json:"asn,omitempty"`
	ASOrg        string `json:"as_org,omitempty"`
	IsDatacenter bool   `json:"is_datacenter,omitempty"`
}

type TrafficEventRow struct {
	WindowStart  time.Time `json:"window_start"`
	AgentID      string    `json:"agent_id"`
	ClientIP     string    `json:"client_ip"`
	CountryCode  string    `json:"country_code,omitempty"`
	ASN          uint32    `json:"asn,omitempty"`
	ASOrg        string    `json:"as_org,omitempty"`
	IsDatacenter bool      `json:"is_datacenter,omitempty"`
	Host         string    `json:"host"`
	Method       string    `json:"method"`
	Path         string    `json:"path"`
	UserAgent    string    `json:"user_agent"`
	StatusCode   int       `json:"status_code"`
	ReqCount     int       `json:"req_count"`
	AvgDurMs     int       `json:"avg_dur_ms"`
	Blocked      bool      `json:"blocked"`
	RuleHint     string    `json:"rule_hint,omitempty"`
}

// --- Analytics & Manual Data Purge DTOs (Admin API) ---

type BreakdownRow struct {
	Key          string  `json:"key"`
	Label        string  `json:"label,omitempty"`
	Total        int64   `json:"total"`
	Blocked      int64   `json:"blocked"`
	Status4xx    int64   `json:"status_4xx,omitempty"`
	Status5xx    int64   `json:"status_5xx,omitempty"`
	AvgDurMs     float64 `json:"avg_dur_ms,omitempty"`
	UniqueIPs    int64   `json:"unique_ips,omitempty"`
	SharePct     float64 `json:"share_pct"`
	CountryCode  string  `json:"country_code,omitempty"`
	ASN          uint32  `json:"asn,omitempty"`
	ASOrg        string  `json:"as_org,omitempty"`
	IsDatacenter bool    `json:"is_datacenter,omitempty"`
	LastSeen     string  `json:"last_seen,omitempty"`
}

type HeatmapCell struct {
	DayOfWeek int   `json:"day_of_week"` // 0=Sun .. 6=Sat (UTC)
	Hour      int   `json:"hour"`        // 0..23 (UTC)
	Total     int64 `json:"total"`
	Blocked   int64 `json:"blocked"`
}

type AnalyticsSummaryResponse struct {
	From                time.Time          `json:"from"`
	To                  time.Time          `json:"to"`
	BucketSec           int                `json:"bucket_sec"`
	TotalRequests       int64              `json:"total_requests"`
	AllowedRequests     int64              `json:"allowed_requests"`
	BlockedRequests     int64              `json:"blocked_requests"`
	PrevTotalRequests   int64              `json:"prev_total_requests"`
	PrevBlockedRequests int64              `json:"prev_blocked_requests"`
	UniqueIPs           int64              `json:"unique_ips"`
	UniqueHosts         int64              `json:"unique_hosts"`
	UniquePaths         int64              `json:"unique_paths"`
	AvgLatencyMs        float64            `json:"avg_latency_ms"`
	Error5xx            int64              `json:"error_5xx"`
	Probe401404         int64              `json:"probe_401_404"`
	Timeseries          []TimeseriesBucket `json:"timeseries"`
	TopHosts            []BreakdownRow     `json:"top_hosts"`
	TopPaths            []BreakdownRow     `json:"top_paths"`
	Methods             []BreakdownRow     `json:"methods"`
	StatusCodes         []BreakdownRow     `json:"status_codes"`
	StatusClasses       []BreakdownRow     `json:"status_classes"`
	Heatmap             []HeatmapCell      `json:"heatmap"`
	Facets              AnalyticsFacets    `json:"facets"`
}

type AnalyticsAttacksResponse struct {
	From               time.Time          `json:"from"`
	To                 time.Time          `json:"to"`
	BucketSec          int                `json:"bucket_sec"`
	TotalBlocked       int64              `json:"total_blocked"`
	TotalDecisions     int64              `json:"total_decisions"`
	ShadowDecisions    int64              `json:"shadow_decisions"`
	DatacenterRequests int64              `json:"datacenter_requests"`
	DatacenterBlocked  int64              `json:"datacenter_blocked"`
	ResidentialBlocked int64              `json:"residential_blocked"`
	Timeseries         []TimeseriesBucket `json:"timeseries"`
	BlockReasons       []BreakdownRow     `json:"block_reasons"`
	TopOffendingIPs    []BreakdownRow     `json:"top_offending_ips"`
	TopSubnets         []BreakdownRow     `json:"top_subnets"`
	TopASNs            []BreakdownRow     `json:"top_asns"`
	TopCountries       []BreakdownRow     `json:"top_countries"`
	TargetedEndpoints  []BreakdownRow     `json:"targeted_endpoints"`
	UACategories       []BreakdownRow     `json:"ua_categories"`
	TopUserAgents      []BreakdownRow     `json:"top_user_agents"`
	Facets             AnalyticsFacets    `json:"facets"`
}

type AnalyticsFacets struct {
	Hosts     []string `json:"hosts"`
	Rules     []string `json:"rules"`
	Methods   []string `json:"methods"`
	Countries []string `json:"countries"`
}

type AnalyticsExplorerResponse struct {
	From       time.Time         `json:"from"`
	To         time.Time         `json:"to"`
	TotalCount int64             `json:"total_count"`
	Limit      int               `json:"limit"`
	Offset     int               `json:"offset"`
	Events     []TrafficEventRow `json:"events"`
	Facets     AnalyticsFacets   `json:"facets"`
}

type IPDossierResponse struct {
	IP              string             `json:"ip"`
	From            time.Time          `json:"from"`
	To              time.Time          `json:"to"`
	CountryCode     string             `json:"country_code,omitempty"`
	ASN             uint32             `json:"asn,omitempty"`
	ASOrg           string             `json:"as_org,omitempty"`
	IsDatacenter    bool               `json:"is_datacenter,omitempty"`
	TotalRequests   int64              `json:"total_requests"`
	BlockedRequests int64              `json:"blocked_requests"`
	AvgLatencyMs    float64            `json:"avg_latency_ms"`
	FirstSeen       *time.Time         `json:"first_seen"`
	LastSeen        *time.Time         `json:"last_seen"`
	Timeseries      []TimeseriesBucket `json:"timeseries"`
	TopHosts        []BreakdownRow     `json:"top_hosts"`
	TopPaths        []BreakdownRow     `json:"top_paths"`
	UserAgents      []BreakdownRow     `json:"user_agents"`
	StatusCodes     []BreakdownRow     `json:"status_codes"`
	Decisions       []DecisionItem     `json:"decisions"`
}

type DataPurgeRequest struct {
	DryRun          bool     `json:"dry_run"`
	Target          string   `json:"target"` // "events", "decisions", "both"
	Before          string   `json:"before,omitempty"`
	From            string   `json:"from,omitempty"`
	To              string   `json:"to,omitempty"`
	Hosts           []string `json:"hosts,omitempty"`
	Path            string   `json:"path,omitempty"`
	IP              string   `json:"ip,omitempty"`
	StatusCodes     []int    `json:"status_codes,omitempty"`
	StatusClass     string   `json:"status_class,omitempty"`
	Blocked         string   `json:"blocked,omitempty"` // "all", "true", "false"
	RuleReasons     []string `json:"rule_reasons,omitempty"`
	OnlyExpiredBans bool     `json:"only_expired_bans,omitempty"`
}

type DataPurgeResponse struct {
	DryRun           bool  `json:"dry_run"`
	MatchedEvents    int64 `json:"matched_events"`
	DeletedEvents    int64 `json:"deleted_events"`
	MatchedDecisions int64 `json:"matched_decisions"`
	DeletedDecisions int64 `json:"deleted_decisions"`
}

type DecisionItem struct {
	ID           int64      `json:"id"`
	RevisionID   int64      `json:"revision_id"`
	Scope        string     `json:"scope"`
	TargetType   string     `json:"target_type"`
	TargetValue  string     `json:"target_value"`
	CountryCode  string     `json:"country_code,omitempty"`
	ASN          uint32     `json:"asn,omitempty"`
	ASOrg        string     `json:"as_org,omitempty"`
	IsDatacenter bool       `json:"is_datacenter,omitempty"`
	Action       string     `json:"action"`
	StatusCode   int        `json:"status_code"`
	Reason       string     `json:"reason"`
	DryRun       bool       `json:"dry_run"`
	ExpiresAt    *time.Time `json:"expires_at"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

type CreateDecisionRequest struct {
	TargetType  string `json:"target_type"` // ip, cidr, domain
	TargetValue string `json:"target_value"`
	StatusCode  int    `json:"status_code"` // 403 or 429
	Reason      string `json:"reason"`
	DurationSec int    `json:"duration_sec"` // 0 = permanent
}

// RuleConfig defines optional route/host/method filters and rule-specific behavior stored in rules.config_json.
type RuleConfig struct {
	Hosts               []string `json:"hosts,omitempty"`
	Methods             []string `json:"methods,omitempty"`
	PathPrefixes        []string `json:"path_prefixes,omitempty"`
	ExcludePathPrefixes []string `json:"exclude_path_prefixes,omitempty"`
	RuleMode            string   `json:"rule_mode,omitempty"` // "rate", "auth_fail", "404_burst", "ai_scraper"
	LocalBurstLimit     int      `json:"local_burst_limit,omitempty"`
	LocalBurstWindowSec int      `json:"local_burst_window_sec,omitempty"`
	ActionMode          string   `json:"action_mode,omitempty"` // "ban", "rate_limit", "dry_run"
	Bots                []string `json:"bots,omitempty"`
	DatacenterRigor     float64  `json:"datacenter_rigor,omitempty"` // (0, 1.0]; e.g. 0.5 = 2x stricter threshold for datacenter ASNs
}

type RuleItem struct {
	ID             string     `json:"id"`
	RuleKey        string     `json:"rule_key"`
	IsCustom       bool       `json:"is_custom"`
	Description    string     `json:"description"`
	Enabled        bool       `json:"enabled"`
	DryRun         bool       `json:"dry_run"`
	Threshold      int        `json:"threshold"`
	WindowSec      int        `json:"window_sec"`
	BanDurationSec int        `json:"ban_duration_sec"`
	StatusCode     int        `json:"status_code"`
	Config         RuleConfig `json:"config"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type UpdateRuleRequest struct {
	Description    *string     `json:"description,omitempty"`
	Enabled        *bool       `json:"enabled,omitempty"`
	DryRun         *bool       `json:"dry_run,omitempty"`
	Threshold      *int        `json:"threshold,omitempty"`
	WindowSec      *int        `json:"window_sec,omitempty"`
	BanDurationSec *int        `json:"ban_duration_sec,omitempty"`
	StatusCode     *int        `json:"status_code,omitempty"`
	Config         *RuleConfig `json:"config,omitempty"`
}

type CreateRuleRequest struct {
	Name           string     `json:"name"`
	Description    string     `json:"description,omitempty"`
	Enabled        bool       `json:"enabled"`
	DryRun         bool       `json:"dry_run"`
	Threshold      int        `json:"threshold"`
	WindowSec      int        `json:"window_sec"`
	BanDurationSec int        `json:"ban_duration_sec"`
	StatusCode     int        `json:"status_code"`
	Config         RuleConfig `json:"config"`
}

type AllowlistItem struct {
	ID          int64     `json:"id"`
	Scope       string    `json:"scope"`
	TargetType  string    `json:"target_type"`
	TargetValue string    `json:"target_value"`
	Note        string    `json:"note"`
	CreatedAt   time.Time `json:"created_at"`
}

type CreateAllowlistRequest struct {
	TargetType  string `json:"target_type"` // ip, cidr, domain
	TargetValue string `json:"target_value"`
	Note        string `json:"note"`
}

type AgentItem struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	AgentType    string     `json:"agent_type"`
	APIKeyPrefix string     `json:"api_key_prefix"`
	LastSeenAt   *time.Time `json:"last_seen_at"`
	LastCursor   int64      `json:"last_cursor"`
	IsActive     bool       `json:"is_active"`
	CreatedAt    time.Time  `json:"created_at"`
}

type CreateAgentRequest struct {
	Name      string `json:"name"`
	AgentType string `json:"agent_type"`
}

type CreateAgentResponse struct {
	Agent  AgentItem `json:"agent"`
	APIKey string    `json:"api_key"` // Returned once on creation
}

// --- Alert Channels DTOs (Admin API) ---

type AlertChannelItem struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	ChannelType  string     `json:"channel_type"` // discord, telegram, slack, webhook
	Enabled      bool       `json:"enabled"`
	CooldownSec  int        `json:"cooldown_sec"`
	NotifyDryRun bool       `json:"notify_dry_run"`
	TargetMasked string     `json:"target_masked"`
	LastSentAt   *time.Time `json:"last_sent_at"`
	LastError    string     `json:"last_error"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

type CreateAlertChannelRequest struct {
	Name         string `json:"name"`
	ChannelType  string `json:"channel_type"`
	Enabled      bool   `json:"enabled"`
	CooldownSec  int    `json:"cooldown_sec"`
	NotifyDryRun bool   `json:"notify_dry_run"`
	WebhookURL   string `json:"webhook_url,omitempty"`
	BotToken     string `json:"bot_token,omitempty"`
	ChatID       string `json:"chat_id,omitempty"`
	HMACSecret   string `json:"hmac_secret,omitempty"`
}

type UpdateAlertChannelRequest struct {
	Name         *string `json:"name,omitempty"`
	Enabled      *bool   `json:"enabled,omitempty"`
	CooldownSec  *int    `json:"cooldown_sec,omitempty"`
	NotifyDryRun *bool   `json:"notify_dry_run,omitempty"`
}

// --- Personal Access Tokens (PAT) DTOs (Admin API) ---

// APITokenItem represents a stored API token without exposing token_hash.
type APITokenItem struct {
	ID          string     `json:"id"`
	TenantID    string     `json:"tenant_id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	Scopes      []string   `json:"scopes"`
	ExpiresAt   *time.Time `json:"expires_at"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
	CreatedAt   time.Time  `json:"created_at"`
}

type CreateAPITokenRequest struct {
	Name          string   `json:"name"`
	Scopes        []string `json:"scopes"`
	ExpiresInDays *int     `json:"expires_in_days,omitempty"`
}

// CreateAPITokenResponse returns the raw secret token exactly once upon creation.
type CreateAPITokenResponse struct {
	Token string `json:"token"`
	APITokenItem
}

// ExportLinkItem represents an active temporary download link without exposing token_hash.
type ExportLinkItem struct {
	ID               string            `json:"id"`
	TenantID         string            `json:"tenant_id"`
	Dataset          string            `json:"dataset"`
	Filename         string            `json:"filename"`
	QueryParams      map[string]string `json:"query_params"`
	DownloadCount    int               `json:"download_count"`
	LastDownloadedAt *time.Time        `json:"last_downloaded_at"`
	ExpiresAt        time.Time         `json:"expires_at"`
	CreatedAt        time.Time         `json:"created_at"`
}

// CreateExportLinkRequest creates a 5-minute unauthenticated export download link.
type CreateExportLinkRequest struct {
	Dataset     string            `json:"dataset"`
	QueryParams map[string]string `json:"query_params,omitempty"`
}

// CreateExportLinkResponse returns the raw token and download URL exactly once upon creation.
type CreateExportLinkResponse struct {
	Token        string `json:"token"`
	DownloadPath string `json:"download_path"`
	DownloadURL  string `json:"download_url"`
	ExportLinkItem
}
