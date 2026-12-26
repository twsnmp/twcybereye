package enrich

import (
	"context"
	"net"
	"strings"
	"time"
)

// PTRResolver abstracts reverse DNS lookups for testability.
type PTRResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

func lookupPTR(ctx context.Context, r PTRResolver, ip string, timeout time.Duration) string {
	if r == nil || ip == "" {
		return ""
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	names, err := r.LookupAddr(qctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(strings.TrimSpace(names[0]), ".")
}

var defaultPTRResolver PTRResolver = net.DefaultResolver
