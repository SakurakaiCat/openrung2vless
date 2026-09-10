// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/openrung/openrung/brokerapi"
)

// uTLS fingerprint the openrung sing-box client dials with
// (connectcore/client/singbox_config.go emits "chrome"); the share link must
// match it or the Reality server sees a different client.
const vlessFingerprint = "chrome"

// validateRelay checks that a descriptor carries everything a VLESS+Reality
// endpoint needs. A zero now disables the expiry check (include-expired).
// Shared by the share-link and Clash output paths so both skip (or reject)
// exactly the same relays.
func validateRelay(relay brokerapi.RelayDescriptor, now time.Time) error {
	if relay.Protocol != brokerapi.ProtocolVLESSRealityVision {
		return fmt.Errorf("relay %s protocol %q is not %s", relay.ID, relay.Protocol, brokerapi.ProtocolVLESSRealityVision)
	}
	if relay.Flow == "" {
		return fmt.Errorf("relay %s has no flow", relay.ID)
	}
	if !now.IsZero() && relay.ExpiresAt.Before(now) {
		return fmt.Errorf("relay %s expired at %s", relay.ID, relay.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if relay.PublicHost == "" || relay.PublicPort <= 0 {
		return fmt.Errorf("relay %s has no public endpoint", relay.ID)
	}
	if relay.ClientID == "" || relay.RealityPublicKey == "" || relay.ShortID == "" || relay.ServerName == "" {
		return fmt.Errorf("relay %s is missing VLESS Reality identity fields", relay.ID)
	}
	return nil
}

// BuildVLESSURI renders one verified relay descriptor as a shareable
// vless:// link with remark as the display name (see uniqueNodeNames). The
// fields map one-to-one onto the sing-box outbound the openrung client builds
// for the same relay, so a link produced here behaves like the relay inside
// the real client (Xray-compatible VLESS+Reality).
func BuildVLESSURI(relay brokerapi.RelayDescriptor, remark string, now time.Time) (string, error) {
	if err := validateRelay(relay, now); err != nil {
		return "", err
	}

	host := relay.PublicHost
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		// IPv6 literals need brackets in an authority.
		if ip.To4() == nil {
			host = "[" + ip.String() + "]"
		}
	}

	q := url.Values{}
	q.Set("type", "tcp")
	q.Set("security", "reality")
	q.Set("sni", relay.ServerName)
	q.Set("pbk", relay.RealityPublicKey)
	q.Set("sid", relay.ShortID)
	q.Set("fp", vlessFingerprint)
	q.Set("flow", relay.Flow)
	q.Set("encryption", "none")

	remark = url.PathEscape(remark)
	// PathEscape leaves '#' alone, but a literal '#' would truncate the
	// fragment for every client that splits on the first one.
	remark = strings.ReplaceAll(remark, "#", "%23")

	return fmt.Sprintf("vless://%s@%s:%d?%s#%s",
		relay.ClientID,
		host,
		relay.PublicPort,
		queryString(q),
		remark,
	), nil
}

// queryString encodes q in a fixed key order so output is stable across runs
// and clients accept it: Xray/sing-box share URIs tolerate any order, but
// stable output makes diffs and dedup meaningful.
func queryString(q url.Values) string {
	order := []string{"type", "security", "sni", "pbk", "sid", "fp", "flow", "encryption"}
	pairs := make([]string, 0, len(order))
	for _, key := range order {
		if value, ok := q[key]; ok {
			pairs = append(pairs, key+"="+uriEscape(value[0]))
		}
	}
	return strings.Join(pairs, "&")
}

// uriEscape percent-encodes a query value for share URIs. url.QueryEscape is
// the right codec except that it writes spaces as '+', which some clients
// parse back as '+' inside a query value; %20 round-trips everywhere.
func uriEscape(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}
