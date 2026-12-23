package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"sapphire/internal/domain/audit"
)

// WebhookConfig configures remote SIEM / HTTP log ingestion.
type WebhookConfig struct {
	Endpoint      string            `json:"endpoint" yaml:"endpoint"`
	Headers       map[string]string `json:"headers" yaml:"headers"`
	BatchSize     int               `json:"batch_size" yaml:"batch_size"`
	FlushInterval time.Duration     `json:"flush_interval" yaml:"flush_interval"`
	BufferSize    int               `json:"buffer_size" yaml:"buffer_size"`
}

// WebhookSink sends batched audit records asynchronously to a remote SIEM or HTTP log intake.
type WebhookSink struct {
	cfg        WebhookConfig
	httpClient *http.Client
	recordChan chan audit.AuditRecord

	mu      sync.Mutex
	closed  bool
	wg      sync.WaitGroup
	flushCh chan chan error
}

// NewWebhookSink creates and starts a background asynchronous SIEM batching sink.
func NewWebhookSink(cfg WebhookConfig) *WebhookSink {
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 50
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 500 * time.Millisecond
	}
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = 2000
	}

	sink := &WebhookSink{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
		},
		recordChan: make(chan audit.AuditRecord, cfg.BufferSize),
		flushCh:    make(chan chan error),
	}

	sink.wg.Add(1)
	go sink.worker()

	return sink
}

func (s *WebhookSink) worker() {
	defer s.wg.Done()

	batch := make([]audit.AuditRecord, 0, s.cfg.BatchSize)
	ticker := time.NewTicker(s.cfg.FlushInterval)
	defer ticker.Stop()

	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := s.sendBatch(batch)
		batch = batch[:0]
		return err
	}

	for {
		select {
		case record, ok := <-s.recordChan:
			if !ok {
				// Channel closed, flush remaining items
				_ = flush()
				return
			}
			batch = append(batch, record)
			if len(batch) >= s.cfg.BatchSize {
				if err := flush(); err != nil {
					slog.Warn("failed sending audit batch to SIEM endpoint", "error", err)
				}
			}

		case <-ticker.C:
			if err := flush(); err != nil {
				slog.Warn("failed periodic audit batch flush to SIEM endpoint", "error", err)
			}

		case respCh := <-s.flushCh:
			err := flush()
			respCh <- err
		}
	}
}

func (s *WebhookSink) sendBatch(batch []audit.AuditRecord) error {
	payloadBytes, err := json.Marshal(batch)
	if err != nil {
		return fmt.Errorf("failed serializing audit batch: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, s.cfg.Endpoint, bytes.NewReader(payloadBytes))
	if err != nil {
		return fmt.Errorf("failed creating SIEM request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Sapphire-SIEM-Forwarder/1.0")

	for k, v := range s.cfg.Headers {
		req.Header.Set(k, v)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("SIEM POST failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("SIEM intake returned HTTP %d", resp.StatusCode)
	}

	return nil
}

// Emit enqueues an audit record for asynchronous transmission.
func (s *WebhookSink) Emit(ctx context.Context, record audit.AuditRecord) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return fmt.Errorf("sink is closed")
	}
	s.mu.Unlock()

	select {
	case s.recordChan <- record:
		return nil
	default:
		// Ring buffer full: log warning rather than blocking proxy traffic
		slog.Warn("SIEM audit buffer full; dropping record to prevent proxy latency degradation", "record_id", record.ID)
		return nil
	}
}

// Flush triggers an immediate synchronous flush of pending records.
func (s *WebhookSink) Flush(ctx context.Context) error {
	respCh := make(chan error, 1)
	select {
	case s.flushCh <- respCh:
		select {
		case err := <-respCh:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close gracefully flushes buffered records and shuts down the background worker.
func (s *WebhookSink) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	close(s.recordChan)
	s.wg.Wait()
	return nil
}
