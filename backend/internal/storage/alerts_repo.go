package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/getSynapside/guard/backend/internal/alerts"
	"github.com/getSynapside/guard/backend/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// SecretBox abstracts AES-256-GCM encryption/decryption for alert channel secrets.
type SecretBox interface {
	Encrypt(plaintext string) (string, error)
	Decrypt(encoded string) (string, error)
}

// AlertStorage wraps Store with secret encryption and appMode policy for alert_channels.
type AlertStorage struct {
	store   *Store
	box     SecretBox
	appMode string
}

func NewAlertStorage(store *Store, box SecretBox, appMode string) *AlertStorage {
	return &AlertStorage{
		store:   store,
		box:     box,
		appMode: appMode,
	}
}

func (a *AlertStorage) ListAlertChannels(ctx context.Context, tenantID string) ([]protocol.AlertChannelItem, error) {
	rows, err := a.store.Pool.Query(ctx, `
		SELECT id::text, name, channel_type, enabled, cooldown_sec, notify_dry_run,
		       target_masked, last_sent_at, last_error, created_at, updated_at
		FROM alert_channels
		WHERE tenant_id = $1::uuid
		ORDER BY created_at DESC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.AlertChannelItem
	for rows.Next() {
		var item protocol.AlertChannelItem
		if err := rows.Scan(
			&item.ID, &item.Name, &item.ChannelType, &item.Enabled, &item.CooldownSec,
			&item.NotifyDryRun, &item.TargetMasked, &item.LastSentAt, &item.LastError,
			&item.CreatedAt, &item.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (a *AlertStorage) CreateAlertChannel(ctx context.Context, tenantID string, req protocol.CreateAlertChannelRequest) (*protocol.AlertChannelItem, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 80 {
		return nil, errors.New("invalid channel name")
	}
	chType := strings.ToLower(strings.TrimSpace(req.ChannelType))
	cooldown := req.CooldownSec
	if cooldown < 0 {
		cooldown = 0
	}
	if cooldown > 86400 {
		cooldown = 86400
	}

	normCfg, masked, err := alerts.ValidateChannelConfig(chType, alerts.ChannelSecretConfig{
		WebhookURL: req.WebhookURL,
		BotToken:   req.BotToken,
		ChatID:     req.ChatID,
		HMACSecret: req.HMACSecret,
	})
	if err != nil {
		return nil, err
	}

	rawJSON, err := json.Marshal(normCfg)
	if err != nil {
		return nil, err
	}

	storedSecret := string(rawJSON)
	if a.box != nil {
		storedSecret, err = a.box.Encrypt(storedSecret)
		if err != nil {
			return nil, fmt.Errorf("encrypt alert secret: %w", err)
		}
	} else if a.appMode == "saas" {
		// TODO(security): KMS_MASTER_KEY is mandatory in SaaS mode for encrypting alert channel secrets at rest.
		return nil, errors.New("KMS_MASTER_KEY is required to store alert credentials in saas mode")
	} else if a.store.Logger != nil {
		// TODO(security): configure KMS_MASTER_KEY in selfhosted mode to encrypt alert channel secrets at rest.
		a.store.Logger.Warn("storing alert channel secret without KMS_MASTER_KEY encryption (selfhosted mode)")
	}

	var item protocol.AlertChannelItem
	err = a.store.Pool.QueryRow(ctx, `
		INSERT INTO alert_channels (tenant_id, name, channel_type, enabled, cooldown_sec, notify_dry_run, config_secret, target_masked)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id::text, name, channel_type, enabled, cooldown_sec, notify_dry_run,
		          target_masked, last_sent_at, last_error, created_at, updated_at
	`, tenantID, name, chType, req.Enabled, cooldown, req.NotifyDryRun, storedSecret, masked).Scan(
		&item.ID, &item.Name, &item.ChannelType, &item.Enabled, &item.CooldownSec,
		&item.NotifyDryRun, &item.TargetMasked, &item.LastSentAt, &item.LastError,
		&item.CreatedAt, &item.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (a *AlertStorage) UpdateAlertChannel(ctx context.Context, tenantID, channelID string, req protocol.UpdateAlertChannelRequest) (*protocol.AlertChannelItem, error) {
	if req.CooldownSec != nil && (*req.CooldownSec < 0 || *req.CooldownSec > 86400) {
		return nil, errors.New("invalid cooldown_sec")
	}
	var name *string
	if req.Name != nil {
		n := strings.TrimSpace(*req.Name)
		if n == "" || len(n) > 80 {
			return nil, errors.New("invalid channel name")
		}
		name = &n
	}

	var item protocol.AlertChannelItem
	err := a.store.Pool.QueryRow(ctx, `
		UPDATE alert_channels SET
			name           = COALESCE($3, name),
			enabled        = COALESCE($4, enabled),
			cooldown_sec   = COALESCE($5, cooldown_sec),
			notify_dry_run = COALESCE($6, notify_dry_run),
			updated_at     = NOW()
		WHERE id = $1::uuid AND tenant_id = $2::uuid
		RETURNING id::text, name, channel_type, enabled, cooldown_sec, notify_dry_run,
		          target_masked, last_sent_at, last_error, created_at, updated_at
	`, channelID, tenantID, name, req.Enabled, req.CooldownSec, req.NotifyDryRun).Scan(
		&item.ID, &item.Name, &item.ChannelType, &item.Enabled, &item.CooldownSec,
		&item.NotifyDryRun, &item.TargetMasked, &item.LastSentAt, &item.LastError,
		&item.CreatedAt, &item.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (a *AlertStorage) DeleteAlertChannel(ctx context.Context, tenantID, channelID string) error {
	ct, err := a.store.Pool.Exec(ctx, `DELETE FROM alert_channels WHERE id = $1::uuid AND tenant_id = $2::uuid`, channelID, tenantID)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (a *AlertStorage) GetAlertChannelForSend(ctx context.Context, tenantID, channelID string) (*alerts.ChannelRecord, error) {
	var rec alerts.ChannelRecord
	var rawSecret string
	err := a.store.Pool.QueryRow(ctx, `
		SELECT id::text, tenant_id::text, name, channel_type, enabled, cooldown_sec, notify_dry_run, config_secret, target_masked
		FROM alert_channels
		WHERE id = $1::uuid AND tenant_id = $2::uuid
	`, channelID, tenantID).Scan(
		&rec.ID, &rec.TenantID, &rec.Name, &rec.ChannelType, &rec.Enabled,
		&rec.CooldownSec, &rec.NotifyDryRun, &rawSecret, &rec.TargetMasked,
	)
	if err != nil {
		return nil, err
	}
	secretCfg, err := a.unsealSecret(rawSecret)
	if err != nil {
		return nil, err
	}
	rec.Secret = secretCfg
	return &rec, nil
}

func (a *AlertStorage) ListEnabledAlertChannelsForSend(ctx context.Context, tenantID string) ([]alerts.ChannelRecord, error) {
	rows, err := a.store.Pool.Query(ctx, `
		SELECT id::text, tenant_id::text, name, channel_type, enabled, cooldown_sec, notify_dry_run, config_secret, target_masked
		FROM alert_channels
		WHERE tenant_id = $1::uuid AND enabled = TRUE
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []alerts.ChannelRecord
	for rows.Next() {
		var rec alerts.ChannelRecord
		var rawSecret string
		if err := rows.Scan(
			&rec.ID, &rec.TenantID, &rec.Name, &rec.ChannelType, &rec.Enabled,
			&rec.CooldownSec, &rec.NotifyDryRun, &rawSecret, &rec.TargetMasked,
		); err != nil {
			return nil, err
		}
		secretCfg, err := a.unsealSecret(rawSecret)
		if err != nil {
			if a.store.Logger != nil {
				a.store.Logger.Warn("failed to decrypt alert channel secret", "channel_id", rec.ID, "err", err)
			}
			continue
		}
		rec.Secret = secretCfg
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (a *AlertStorage) UpdateAlertDeliveryStatus(ctx context.Context, channelID, lastErr string) {
	if lastErr == "" {
		_, _ = a.store.Pool.Exec(ctx, `
			UPDATE alert_channels SET last_sent_at = NOW(), last_error = '', updated_at = NOW()
			WHERE id = $1::uuid
		`, channelID)
		return
	}
	_, _ = a.store.Pool.Exec(ctx, `
		UPDATE alert_channels SET last_error = $2, updated_at = NOW()
		WHERE id = $1::uuid
	`, channelID, lastErr)
}

func (a *AlertStorage) unsealSecret(raw string) (alerts.ChannelSecretConfig, error) {
	plain := raw
	if strings.HasPrefix(raw, "enc:v1:") {
		if a.box == nil {
			return alerts.ChannelSecretConfig{}, errors.New("encrypted alert secret requires KMS_MASTER_KEY")
		}
		dec, err := a.box.Decrypt(raw)
		if err != nil {
			return alerts.ChannelSecretConfig{}, err
		}
		plain = dec
	}
	var cfg alerts.ChannelSecretConfig
	if err := json.Unmarshal([]byte(plain), &cfg); err != nil {
		return alerts.ChannelSecretConfig{}, err
	}
	return cfg, nil
}
