// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"strings"

	"github.com/openrung/openrung/brokerapi"
)

// countryNames maps the ISO 3166-1 alpha-2 codes this network actually
// deploys in to the Chinese country/region name shown in node names. Codes
// outside the table still get their flag emoji; the name then falls back to
// the broker's Country string, then the raw code.
var countryNames = map[string]string{
	"US": "美国",
	"JP": "日本",
	"SG": "新加坡",
	"KR": "韩国",
	"DE": "德国",
	"FR": "法国",
	"GB": "英国",
}

// flagEmoji renders an ISO 3166-1 alpha-2 country code as the regional
// indicator flag emoji (each ASCII letter maps to U+1F1E6..U+1F1FF).
// Anything that is not exactly two letters yields "".
func flagEmoji(code string) string {
	if len(code) != 2 {
		return ""
	}
	runes := make([]rune, 0, 2)
	for i := range 2 {
		c := code[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if c < 'A' || c > 'Z' {
			return ""
		}
		runes = append(runes, rune(0x1F1E6)+rune(c-'A'))
	}
	return string(runes)
}

// nodeName renders a relay's display name as "(flag) (country/region name)",
// e.g. "🇯🇵 日本". The flag comes from the broker-resolved geo country code;
// a valid code outside countryNames keeps the flag and falls back to the
// broker's English Country string, then the bare code. Without a usable code
// the name degrades to Country, then Label, then ID, with no flag.
func nodeName(relay brokerapi.RelayDescriptor) string {
	code := strings.ToUpper(strings.TrimSpace(relay.CountryCode))
	flag := flagEmoji(code)

	name := countryNames[code]
	if name == "" {
		name = strings.TrimSpace(relay.Country)
	}
	if name == "" && flag != "" {
		name = code
	}
	if name != "" {
		if flag != "" {
			return flag + " " + name
		}
		return name
	}
	if label := strings.TrimSpace(relay.Label); label != "" {
		return label
	}
	return relay.ID
}

// uniqueNodeNames assigns every relay a collision-free display name. Relays
// sharing one base name get " 01"/" 02" sequence suffixes; a lone relay keeps
// its bare "🇯🇵 日本" form. Clash requires unique proxy names, and the
// proxy-group in the generated config references each node by this name.
func uniqueNodeNames(relays []brokerapi.RelayDescriptor) []string {
	bases := make([]string, len(relays))
	counts := make(map[string]int, len(relays))
	for i, relay := range relays {
		bases[i] = nodeName(relay)
		counts[bases[i]]++
	}
	seen := make(map[string]int, len(relays))
	names := make([]string, len(relays))
	for i, base := range bases {
		if counts[base] > 1 {
			seen[base]++
			names[i] = fmt.Sprintf("%s %02d", base, seen[base])
		} else {
			names[i] = base
		}
	}
	return names
}
