package enrich

import (
	"container/list"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/twsnmp/twcybereye/internal/event"
)

const (
	DefaultCacheSize  = 10000
	DefaultCacheTTL   = 24 * time.Hour
	DefaultWorkerNum  = 4
	DefaultQueueDepth = 2048
)

// Options configures the asynchronous attacker enrichment worker.
type Options struct {
	EnablePTR    bool
	PTRTimeout   time.Duration
	PTRResolver  PTRResolver
	GeoIPCity    string
	GeoIPASN     string
	EnableRDAP   bool
	RDAPClient   *RDAPClient
	AbuseIPDBKey string
	CacheSize    int
	CacheTTL     time.Duration
	Workers      int
	Next         func(event.Event)
}

type cacheEntry struct {
	ip        string
	info      *event.AttackerInfo
	expiresAt time.Time
}

// Enricher asynchronously enriches events with attacker metadata using an LRU+TTL cache.
type Enricher struct {
	opts       Options
	geoip      *GeoIPReader
	rdap       *RDAPClient
	abuseHTTP  *http.Client
	ch         chan event.Event
	wg         sync.WaitGroup
	closeOnce  sync.Once
	closed     atomic.Bool
	chMu       sync.RWMutex
	cacheMu    sync.Mutex
	cacheMap   map[string]*list.Element
	cacheOrder *list.List
	now        func() time.Time
}

// New creates and starts an asynchronous Enricher.
func New(opts Options) (*Enricher, error) {
	if opts.CacheSize <= 0 {
		opts.CacheSize = DefaultCacheSize
	}
	if opts.CacheTTL <= 0 {
		opts.CacheTTL = DefaultCacheTTL
	}
	if opts.PTRTimeout <= 0 {
		opts.PTRTimeout = 1500 * time.Millisecond
	}
	if opts.PTRResolver == nil {
		opts.PTRResolver = defaultPTRResolver
	}
	if opts.Workers <= 0 {
		opts.Workers = DefaultWorkerNum
	}

	geo, err := OpenGeoIP(opts.GeoIPCity, opts.GeoIPASN)
	if err != nil {
		return nil, err
	}

	rdapClient := opts.RDAPClient
	if opts.EnableRDAP && rdapClient == nil {
		rdapClient = NewRDAPClient("", nil)
	}

	e := &Enricher{
		opts:       opts,
		geoip:      geo,
		rdap:       rdapClient,
		abuseHTTP:  &http.Client{Timeout: 3 * time.Second},
		ch:         make(chan event.Event, DefaultQueueDepth),
		cacheMap:   make(map[string]*list.Element, 256),
		cacheOrder: list.New(),
		now:        time.Now,
	}

	for range opts.Workers {
		e.wg.Add(1)
		go e.worker()
	}
	return e, nil
}

// Enqueue submits an event for asynchronous enrichment without blocking the caller.
func (e *Enricher) Enqueue(ev event.Event) {
	e.chMu.RLock()
	defer e.chMu.RUnlock()
	if e.closed.Load() {
		return
	}
	select {
	case e.ch <- ev:
	default:
		// If enrichment queue is saturated, emit un-enriched rather than blocking or losing the alert.
		if e.opts.Next != nil {
			e.opts.Next(ev)
		}
	}
}

func (e *Enricher) worker() {
	defer e.wg.Done()
	for ev := range e.ch {
		if info := e.lookupIP(context.Background(), ev.SrcIP); info != nil {
			cp := *info
			ev.Attacker = &cp
		}
		if e.opts.Next != nil {
			e.opts.Next(ev)
		}
	}
}

func (e *Enricher) lookupIP(ctx context.Context, ip string) *event.AttackerInfo {
	if ip == "" {
		return nil
	}
	if info, ok := e.cacheGet(ip); ok {
		return info
	}

	info := &event.AttackerInfo{}
	hasData := false

	if e.opts.EnablePTR {
		if ptr := lookupPTR(ctx, e.opts.PTRResolver, ip, e.opts.PTRTimeout); ptr != "" {
			info.PTR = ptr
			hasData = true
		}
	}

	if e.geoip != nil {
		g := e.geoip.Lookup(ip)
		if g.Country != "" {
			info.Country = g.Country
			hasData = true
		}
		if g.City != "" {
			info.City = g.City
			hasData = true
		}
		if g.ASN > 0 {
			info.ASN = g.ASN
			hasData = true
		}
		if g.Org != "" {
			info.Org = g.Org
			hasData = true
		}
	}

	if e.opts.EnableRDAP && e.rdap != nil && isPublicIP(ip) {
		if r, err := e.rdap.Lookup(ctx, ip); err == nil {
			if r.Name != "" {
				info.RDAPName = r.Name
				hasData = true
			}
			if info.Country == "" && r.Country != "" {
				info.Country = r.Country
				hasData = true
			}
		}
	}

	if e.opts.AbuseIPDBKey != "" && isPublicIP(ip) {
		if score, ok := e.lookupAbuseIPDB(ctx, ip); ok {
			info.AbusePct = score
			hasData = true
		}
	}

	var stored *event.AttackerInfo
	if hasData {
		stored = info
	}
	e.cacheSet(ip, stored)
	return stored
}

func (e *Enricher) lookupAbuseIPDB(ctx context.Context, ip string) (int, bool) {
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	u := "https://api.abuseipdb.com/api/v2/check?ipAddress=" + url.QueryEscape(ip) + "&maxAgeInDays=90"
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("Key", e.opts.AbuseIPDBKey)
	req.Header.Set("Accept", "application/json")

	resp, err := e.abuseHTTP.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return 0, false
	}
	var parsed struct {
		Data struct {
			AbuseConfidenceScore int `json:"abuseConfidenceScore"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return 0, false
	}
	return parsed.Data.AbuseConfidenceScore, true
}

func (e *Enricher) cacheGet(ip string) (*event.AttackerInfo, bool) {
	e.cacheMu.Lock()
	defer e.cacheMu.Unlock()
	elem, ok := e.cacheMap[ip]
	if !ok {
		return nil, false
	}
	ce := elem.Value.(*cacheEntry)
	if e.now().After(ce.expiresAt) {
		e.cacheOrder.Remove(elem)
		delete(e.cacheMap, ip)
		return nil, false
	}
	e.cacheOrder.MoveToFront(elem)
	return ce.info, true
}

func (e *Enricher) cacheSet(ip string, info *event.AttackerInfo) {
	e.cacheMu.Lock()
	defer e.cacheMu.Unlock()
	if elem, ok := e.cacheMap[ip]; ok {
		ce := elem.Value.(*cacheEntry)
		ce.info = info
		ce.expiresAt = e.now().Add(e.opts.CacheTTL)
		e.cacheOrder.MoveToFront(elem)
		return
	}
	if e.cacheOrder.Len() >= e.opts.CacheSize {
		oldest := e.cacheOrder.Back()
		if oldest != nil {
			e.cacheOrder.Remove(oldest)
			delete(e.cacheMap, oldest.Value.(*cacheEntry).ip)
		}
	}
	elem := e.cacheOrder.PushFront(&cacheEntry{
		ip:        ip,
		info:      info,
		expiresAt: e.now().Add(e.opts.CacheTTL),
	})
	e.cacheMap[ip] = elem
}

// Close flushes queued events and releases MMDB handles.
func (e *Enricher) Close() error {
	var err error
	e.closeOnce.Do(func() {
		e.chMu.Lock()
		e.closed.Store(true)
		close(e.ch)
		e.chMu.Unlock()

		e.wg.Wait()
		if e.geoip != nil {
			err = e.geoip.Close()
		}
	})
	return err
}

func isPublicIP(ipStr string) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	return !addr.IsLoopback() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() && !addr.IsUnspecified()
}
