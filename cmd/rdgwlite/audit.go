package main

import (
	"context"
	"errors"
	"time"
)

const auditSchema = `
CREATE TABLE IF NOT EXISTS audit_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 occurred_at TEXT NOT NULL,
 event TEXT NOT NULL,
 connection_id TEXT NOT NULL,
 source_ip TEXT NOT NULL,
 username TEXT NOT NULL,
 resource TEXT NOT NULL,
 result TEXT NOT NULL,
 duration_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS audit_events_time ON audit_events(id DESC);
`

type auditEvent struct {
	ID           int64  `json:"id"`
	OccurredAt   string `json:"occurred_at"`
	Event        string `json:"event"`
	ConnectionID string `json:"connection_id"`
	SourceIP     string `json:"source_ip"`
	Username     string `json:"username"`
	Resource     string `json:"resource"`
	Result       string `json:"result"`
	DurationMS   int64  `json:"duration_ms"`
}

func (s *store) recordAudit(event, id, source, username, resource, result string, duration time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit_events
	(occurred_at,event,connection_id,source_ip,username,resource,result,duration_ms)
	VALUES(?,?,?,?,?,?,?,?)`, time.Now().UTC().Format(time.RFC3339Nano), event, id, source,
		username, resource, result, duration.Milliseconds())
	return err
}

func (s *store) listAudit(ctx context.Context, offset, limit int) ([]auditEvent, int, error) {
	if offset < 0 || offset > 1_000_000_000 || limit < 1 || limit > 500 {
		return nil, 0, errors.New("invalid audit page")
	}
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_events").Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,occurred_at,event,connection_id,source_ip,username,resource,result,duration_ms
	FROM audit_events ORDER BY id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	result := make([]auditEvent, 0, limit)
	for rows.Next() {
		var event auditEvent
		if err := rows.Scan(&event.ID, &event.OccurredAt, &event.Event, &event.ConnectionID,
			&event.SourceIP, &event.Username, &event.Resource, &event.Result, &event.DurationMS); err != nil {
			return nil, 0, err
		}
		result = append(result, event)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return result, total, nil
}
