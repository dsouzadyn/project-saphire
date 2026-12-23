package http

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"sapphire/internal/application/proxy"
	"sapphire/internal/domain/session"
)

// SessionMapping associates a client-facing session with its upstream MCP session.
type SessionMapping struct {
	ClientSessionID   string
	UpstreamSessionID string
	UpstreamEndpoint  string // e.g. "/message?sessionId=xyz"
	Session           *session.Session
	CreatedAt         time.Time
}

// Option configures optional Server settings.
type Option func(*Server)

// WithMaxSessions limits the number of concurrent active SSE sessions (0 = unlimited).
func WithMaxSessions(limit int) Option {
	return func(s *Server) {
		if limit > 0 {
			s.maxSessions = limit
		}
	}
}

// Server provides an HTTP and Server-Sent Events (SSE) reverse proxy gateway for MCP.
type Server struct {
	listenAddr     string
	upstreamURL    *url.URL
	pipeline       *proxy.Pipeline
	sessionFactory func(clientSessionID string, r *http.Request) *session.Session
	httpClient     *http.Client
	maxSessions    int

	mu       sync.RWMutex
	sessions map[string]*SessionMapping // keyed by clientSessionID
	httpSrv  *http.Server
}

// NewServer creates a new HTTP/SSE MCP gateway proxy.
func NewServer(
	listenAddr string,
	upstreamTarget string,
	pipeline *proxy.Pipeline,
	sessionFactory func(clientSessionID string, r *http.Request) *session.Session,
	opts ...Option,
) (*Server, error) {
	parsedURL, err := url.Parse(upstreamTarget)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream URL %q: %w", upstreamTarget, err)
	}

	s := &Server{
		listenAddr:     listenAddr,
		upstreamURL:    parsedURL,
		pipeline:       pipeline,
		sessionFactory: sessionFactory,
		httpClient: &http.Client{
			Timeout: 0, // No global timeout for long-lived SSE streams
		},
		sessions: make(map[string]*SessionMapping),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// ActiveSessions returns the number of currently tracked SSE sessions.
func (s *Server) ActiveSessions() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}

func generateID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Handler returns the http.Handler for the gateway.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/sse", s.handleSSE)
	mux.HandleFunc("/message", s.handleMessage)
	return mux
}

// Start begins listening on the configured address.
func (s *Server) Start() error {
	s.httpSrv = &http.Server{
		Addr:              s.listenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s.httpSrv.ListenAndServe()
}

// Shutdown gracefully shuts down the server.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.httpSrv != nil {
		return s.httpSrv.Shutdown(ctx)
	}
	return nil
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"UP","gateway":"sapphire"}`))
}

// handleSSE proxies client SSE subscriptions, establishing an upstream SSE connection.
func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported by client", http.StatusBadRequest)
		return
	}

	clientSessionID := generateID()
	sess := s.sessionFactory(clientSessionID, r)
	mapping := &SessionMapping{
		ClientSessionID: clientSessionID,
		Session:         sess,
		CreatedAt:       time.Now(),
	}

	s.mu.Lock()
	if s.maxSessions > 0 && len(s.sessions) >= s.maxSessions {
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprintf(w, `{"error":"concurrent SSE session limit (%d) reached; configure SAPPHIRE_LICENSE_KEY for unlimited HTTP/SSE gateway capacity"}`, s.maxSessions)
		return
	}
	s.sessions[clientSessionID] = mapping
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.sessions, clientSessionID)
		s.mu.Unlock()
	}()

	// Build upstream request
	upstreamReqURL := *s.upstreamURL
	upstreamReqURL.Path = "/sse"
	upstreamReqURL.RawQuery = r.URL.RawQuery

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, upstreamReqURL.String(), nil)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed creating upstream request: %v", err), http.StatusBadGateway)
		return
	}
	req.Header.Set("Accept", "text/event-stream")
	// Forward auth headers if present
	if auth := r.Header.Get("Authorization"); auth != "" {
		req.Header.Set("Authorization", auth)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed connecting to upstream MCP server: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		http.Error(w, fmt.Sprintf("Upstream returned status %d", resp.StatusCode), resp.StatusCode)
		return
	}

	// Set client response headers for SSE
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	reader := bufio.NewReader(resp.Body)
	var currentEvent string
	var dataBuffer bytes.Buffer

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			if err != io.EOF && r.Context().Err() == nil {
				slog.Warn("upstream sse connection closed with error", "error", err)
			}
			return
		}

		trimmed := strings.TrimRight(line, "\r\n")

		if strings.HasPrefix(trimmed, "event:") {
			currentEvent = strings.TrimSpace(strings.TrimPrefix(trimmed, "event:"))
			continue
		}

		if strings.HasPrefix(trimmed, "data:") {
			dataPayload := strings.TrimPrefix(trimmed, "data:")
			dataPayload = strings.TrimPrefix(dataPayload, " ")
			if dataBuffer.Len() > 0 {
				dataBuffer.WriteString("\n")
			}
			dataBuffer.WriteString(dataPayload)
			continue
		}

		// Empty line marks end of an SSE event
		if trimmed == "" {
			if currentEvent == "endpoint" {
				// Intercept upstream endpoint event: e.g. "/message?sessionId=upstream_id"
				upstreamEndpoint := dataBuffer.String()
				mapping.UpstreamEndpoint = upstreamEndpoint

				// Parse upstream session ID if present
				if u, err := url.Parse(upstreamEndpoint); err == nil {
					mapping.UpstreamSessionID = u.Query().Get("sessionId")
				}

				// Rewrite endpoint event to point to Sapphire gateway
				clientEndpoint := fmt.Sprintf("/message?sessionId=%s", clientSessionID)
				_, _ = fmt.Fprintf(w, "event: endpoint\ndata: %s\n\n", clientEndpoint)
				flusher.Flush()

			} else if dataBuffer.Len() > 0 {
				rawPayload := dataBuffer.Bytes()

				// Inspect and redact outbound payload through DLP pipeline
				outRes, err := s.pipeline.InspectOutbound(r.Context(), sess, rawPayload)
				if err != nil {
					slog.Error("outbound inspection error in sse stream", "error", err)
					// Fail-closed
					_, _ = fmt.Fprintf(w, "event: error\ndata: {\"error\":\"outbound inspection failure\"}\n\n")
					flusher.Flush()
					return
				}

				if currentEvent != "" {
					_, _ = fmt.Fprintf(w, "event: %s\n", currentEvent)
				}
				_, _ = fmt.Fprintf(w, "data: %s\n\n", string(outRes.Payload))
				flusher.Flush()
			}

			currentEvent = ""
			dataBuffer.Reset()
		}
	}
}

// handleMessage intercepts inbound client JSON-RPC requests sent via POST /message.
func (s *Server) handleMessage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	clientSessionID := r.URL.Query().Get("sessionId")
	s.mu.RLock()
	mapping, exists := s.sessions[clientSessionID]
	s.mu.RUnlock()

	var sess *session.Session
	var upstreamEndpoint string

	if exists {
		sess = mapping.Session
		upstreamEndpoint = mapping.UpstreamEndpoint
	} else {
		// Ad-hoc session if not tracked via SSE
		sess = s.sessionFactory(clientSessionID, r)
		upstreamEndpoint = fmt.Sprintf("/message?sessionId=%s", clientSessionID)
	}

	bodyBytes, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16*1024*1024))
	if err != nil {
		http.Error(w, "Payload too large or read error", http.StatusBadRequest)
		return
	}

	// Inbound inspection through Sapphire pipeline
	inRes, err := s.pipeline.InspectInbound(r.Context(), sess, bodyBytes)
	if err != nil {
		http.Error(w, fmt.Sprintf("Inbound inspection error: %v", err), http.StatusInternalServerError)
		return
	}

	if inRes.Action == proxy.ActionBlockWithError {
		// Blocked: return synthetic JSON-RPC error response immediately
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(inRes.Payload)
		return
	}

	// Forward to upstream
	forwardURL := *s.upstreamURL
	if upstreamEndpoint != "" {
		if strings.HasPrefix(upstreamEndpoint, "http://") || strings.HasPrefix(upstreamEndpoint, "https://") {
			if u, err := url.Parse(upstreamEndpoint); err == nil {
				forwardURL = *u
			}
		} else {
			forwardURL.Path = strings.Split(upstreamEndpoint, "?")[0]
			if parts := strings.SplitN(upstreamEndpoint, "?", 2); len(parts) > 1 {
				forwardURL.RawQuery = parts[1]
			}
		}
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, forwardURL.String(), bytes.NewReader(inRes.Payload))
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed creating upstream POST request: %v", err), http.StatusBadGateway)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if auth := r.Header.Get("Authorization"); auth != "" {
		req.Header.Set("Authorization", auth)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		http.Error(w, fmt.Sprintf("Upstream forward error: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		http.Error(w, "Error reading upstream response", http.StatusBadGateway)
		return
	}

	// If upstream returned direct JSON content, inspect and sanitize it
	outPayload := respBody
	if len(respBody) > 0 && strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		outRes, err := s.pipeline.InspectOutbound(r.Context(), sess, respBody)
		if err == nil {
			outPayload = outRes.Payload
		}
	}

	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(outPayload)
}
