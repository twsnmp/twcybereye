package enrich

import (
	"fmt"
	"net"

	"github.com/oschwald/geoip2-golang"
)

// GeoIPResult holds offline MMDB lookup results.
type GeoIPResult struct {
	Country string
	City    string
	ASN     uint
	Org     string
}

// GeoIPReader wraps optional MaxMind/DB-IP City and ASN MMDB readers.
type GeoIPReader struct {
	city *geoip2.Reader
	asn  *geoip2.Reader
}

// OpenGeoIP opens optional City and ASN MMDB files. Empty paths are skipped.
func OpenGeoIP(cityPath, asnPath string) (*GeoIPReader, error) {
	r := &GeoIPReader{}
	if cityPath != "" {
		db, err := geoip2.Open(cityPath)
		if err != nil {
			return nil, fmt.Errorf("open geoip city mmdb %q: %w", cityPath, err)
		}
		r.city = db
	}
	if asnPath != "" {
		db, err := geoip2.Open(asnPath)
		if err != nil {
			if r.city != nil {
				_ = r.city.Close()
			}
			return nil, fmt.Errorf("open geoip asn mmdb %q: %w", asnPath, err)
		}
		r.asn = db
	}
	return r, nil
}

// Lookup returns country, city, ASN, and organization metadata for ip.
func (g *GeoIPReader) Lookup(ipStr string) GeoIPResult {
	if g == nil || (g.city == nil && g.asn == nil) {
		return GeoIPResult{}
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return GeoIPResult{}
	}

	var res GeoIPResult
	if g.city != nil {
		if rec, err := g.city.City(ip); err == nil && rec != nil {
			res.Country = rec.Country.IsoCode
			if en, ok := rec.City.Names["en"]; ok {
				res.City = en
			}
		}
	}
	if g.asn != nil {
		if rec, err := g.asn.ASN(ip); err == nil && rec != nil {
			res.ASN = rec.AutonomousSystemNumber
			res.Org = rec.AutonomousSystemOrganization
		}
	}
	return res
}

// Close releases open MMDB handles.
func (g *GeoIPReader) Close() error {
	if g == nil {
		return nil
	}
	var firstErr error
	if g.city != nil {
		if err := g.city.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if g.asn != nil {
		if err := g.asn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
