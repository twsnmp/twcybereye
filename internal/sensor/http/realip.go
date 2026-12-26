package httpsensor

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// ExtractClientIP determines the attacker IP and source port based on the configured real-ip mode.
func ExtractClientIP(r *http.Request, mode string) (string, int) {
	remoteIP, remotePort := splitHostPort(r.RemoteAddr)

	switch mode {
	case "cf":
		if ip := parseValidIP(r.Header.Get("CF-Connecting-IP")); ip != "" {
			return ip, remotePort
		}
	case "xff":
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first, _, _ := strings.Cut(xff, ",")
			if ip := parseValidIP(first); ip != "" {
				return ip, remotePort
			}
		}
	case "proxy", "remote":
		// For "proxy", go-proxyproto already updates RemoteAddr on the connection.
	}
	return remoteIP, remotePort
}

func splitHostPort(addr string) (string, int) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return strings.TrimSpace(addr), 0
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func parseValidIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return addr.String()
}
