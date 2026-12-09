// SPDX-License-Identifier: AGPL-3.0-only

package proxy

import (
	"fmt"
	"net/netip"

	"github.com/rylanq/ryprox/internal/store"
)

// ipRules is a route's address and country list, ready for matching.
type ipRules struct {
	allow     bool // true: only listed visitors; false: everyone but them
	prefixes  []netip.Prefix
	countries map[string]bool
}

func newIPRules(r store.IPRules) (*ipRules, error) {
	if r.Mode == store.RulesOff {
		return nil, nil //nolint:nilnil // no rules is a valid result
	}
	out := &ipRules{allow: r.Mode == store.RulesAllow, countries: map[string]bool{}}
	for _, a := range r.Addresses {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			ip, err2 := netip.ParseAddr(a)
			if err2 != nil {
				return nil, fmt.Errorf("address rule %q is not valid", a)
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		out.prefixes = append(out.prefixes, p)
	}
	for _, c := range r.Countries {
		out.countries[c] = true
	}
	return out, nil
}

func remoteIP(remoteAddr string) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		ip, err := netip.ParseAddr(remoteAddr)
		return ip.Unmap().WithZone(""), err == nil
	}
	return ap.Addr().Unmap().WithZone(""), true
}

// allows reports whether a visitor may use the route. An address that
// can't be read, or whose country isn't known, never matches a list: it is
// refused by an allow list and let through by a block list.
func (r *ipRules) allows(remoteAddr string, country func(netip.Addr) string) bool {
	if r == nil {
		return true
	}
	ip, ok := remoteIP(remoteAddr)
	if !ok {
		return !r.allow
	}
	match := false
	for _, p := range r.prefixes {
		if p.Contains(ip) {
			match = true
			break
		}
	}
	if !match && len(r.countries) > 0 && country != nil {
		if c := country(ip); c != "" {
			match = r.countries[c]
		}
	}
	return match == r.allow
}
