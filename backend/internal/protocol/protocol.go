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
	TotalRequests   int64          `json:"total_requests"`
	BlockedRequests int64          `json:"blocked_requests"`
	ActiveBans      int64          `json:"active_bans"`
	DryRunHits      int64          `json:"dry_run_hits"`
	ActiveAgents    int64          `json:"active_agents"`
	GeoIPEnabled    bool           `json:"geoip_enabled"`
	TopBlockedIPs   []TopCounter   `json:"top_blocked_ips"`
	TopCountries    []TopCounter   `json:"top_countries,omitempty"`
	TopPaths        []TopCounter   `json:"top_paths"`
	RecentDecisions []DecisionItem `json:"recent_decisions"`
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
