package storage

import (
	"context"
	"fmt"
	"time"
)

// EnsurePartitions creates daily partitions for traffic_events from yesterday through +3 days,
// and drops partitions older than retentionDays.
// Partition identifiers are derived strictly from time.Time.Format("2006_01_02") (never user input).
func (s *Store) EnsurePartitions(ctx context.Context, retentionDays int) error {
	now := time.Now().UTC().Truncate(24 * time.Hour)

	for offset := -1; offset <= 3; offset++ {
		day := now.AddDate(0, 0, offset)
		nextDay := day.AddDate(0, 0, 1)
		tableName := "traffic_events_" + day.Format("2006_01_02")

		ddl := fmt.Sprintf(
			`CREATE TABLE IF NOT EXISTS %s PARTITION OF traffic_events FOR VALUES FROM ('%s') TO ('%s')`,
			tableName,
			day.Format("2006-01-02T00:00:00Z"),
			nextDay.Format("2006-01-02T00:00:00Z"),
		)
		if _, err := s.Pool.Exec(ctx, ddl); err != nil {
			return fmt.Errorf("create partition %s: %w", tableName, err)
		}
	}

	if retentionDays > 0 {
		cutoff := now.AddDate(0, 0, -retentionDays)
		for i := 1; i <= 7; i++ {
			oldDay := cutoff.AddDate(0, 0, -i)
			oldTable := "traffic_events_" + oldDay.Format("2006_01_02")
			if _, err := s.Pool.Exec(ctx, fmt.Sprintf(`DROP TABLE IF EXISTS %s`, oldTable)); err != nil {
				s.Logger.Warn("failed to drop expired partition", "table", oldTable, "err", err)
			}
		}
	}

	return nil
}

// StartPartitionMaintainer runs EnsurePartitions periodically in the background.
func (s *Store) StartPartitionMaintainer(ctx context.Context, retentionDays int) {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.EnsurePartitions(ctx, retentionDays); err != nil {
				s.Logger.Error("partition maintenance failed", "err", err)
			}
		}
	}
}
