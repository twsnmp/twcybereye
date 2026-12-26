package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// RDAPResult contains network registration info from an RDAP server.
type RDAPResult struct {
	Name    string
	Country string
}

// RDAPClient queries RDAP endpoints with strict rate limiting (1 req/sec).
type RDAPClient struct {
	baseURL  string
	client   *http.Client
	mu       sync.Mutex
	lastReq  time.Time
	minDelay time.Duration
}

// NewRDAPClient creates a rate-limited RDAP client.
func NewRDAPClient(baseURL string, client *http.Client) *RDAPClient {
	if baseURL == "" {
		baseURL = "https://rdap.arin.net/registry/ip/"
	}
	if !strings.HasSuffix(baseURL, "/") {
		baseURL += "/"
	}
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	return &RDAPClient{
		baseURL:  baseURL,
		client:   client,
		minDelay: time.Second,
	}
}

// Lookup fetches RDAP network name and country for an IP address.
func (c *RDAPClient) Lookup(ctx context.Context, ip string) (RDAPResult, error) {
	if c == nil || ip == "" {
		return RDAPResult{}, nil
	}

	c.mu.Lock()
	wait := c.minDelay - time.Since(c.lastReq)
	if wait > 0 {
		c.mu.Unlock()
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return RDAPResult{}, ctx.Err()
		}
		c.mu.Lock()
	}
	c.lastReq = time.Now()
	c.mu.Unlock()

	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(qctx, http.MethodGet, c.baseURL+url.PathEscape(ip), nil)
	if err != nil {
		return RDAPResult{}, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return RDAPResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return RDAPResult{}, fmt.Errorf("rdap status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return RDAPResult{}, err
	}

	var parsed struct {
		Name    string `json:"name"`
		Country string `json:"country"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return RDAPResult{}, err
	}
	return RDAPResult{
		Name:    strings.TrimSpace(parsed.Name),
		Country: strings.TrimSpace(parsed.Country),
	}, nil
}
