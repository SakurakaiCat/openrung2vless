// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openrung/openrung/brokerapi"
)

var testNow = time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)

func testRelay() brokerapi.RelayDescriptor {
	return brokerapi.RelayDescriptor{
		ID:               "relay_abc123",
		PublicHost:       "192.0.2.1",
		PublicPort:       443,
		Protocol:         brokerapi.ProtocolVLESSRealityVision,
		ClientID:         "2c08df10-4ef4-4ab9-95c6-cb1e94cdb2ff",
		RealityPublicKey: "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc",
		ShortID:          "5f7a8d9c01ab23cd",
		ServerName:       "www.example.com",
		Flow:             brokerapi.FlowVision,
		ExitMode:         brokerapi.ExitModeDirect,
		ExpiresAt:        testNow.Add(time.Hour),
	}
}

func TestBuildVLESSURI(t *testing.T) {
	const baseQuery = "type=tcp&security=reality&sni=www.example.com" +
		"&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc" +
		"&sid=5f7a8d9c01ab23cd&fp=chrome&flow=xtls-rprx-vision&encryption=none"

	tests := []struct {
		name    string
		remark  string
		mutate  func(*brokerapi.RelayDescriptor)
		now     time.Time
		want    string
		wantErr string
	}{
		{
			name:   "direct relay with plain remark",
			remark: "relay_abc123",
			now:    testNow,
			want: "vless://2c08df10-4ef4-4ab9-95c6-cb1e94cdb2ff@192.0.2.1:443?" + baseQuery +
				"#relay_abc123",
		},
		{
			name:   "flag-and-name remark is percent-encoded",
			remark: "🇯🇵 日本",
			now:    testNow,
			want: "vless://2c08df10-4ef4-4ab9-95c6-cb1e94cdb2ff@192.0.2.1:443?" + baseQuery +
				"#%F0%9F%87%AF%F0%9F%87%B5%20%E6%97%A5%E6%9C%AC",
		},
		{
			name:   "spaces and ampersand in remark are escaped",
			remark: "kr-seoul 1 & fast",
			now:    testNow,
			want: "vless://2c08df10-4ef4-4ab9-95c6-cb1e94cdb2ff@192.0.2.1:443?" + baseQuery +
				"#kr-seoul%201%20&%20fast",
		},
		{
			name:   "ipv6 host gets brackets",
			remark: "node",
			now:    testNow,
			mutate: func(r *brokerapi.RelayDescriptor) {
				r.PublicHost = "2001:db8::1"
			},
			want: "vless://2c08df10-4ef4-4ab9-95c6-cb1e94cdb2ff@[2001:db8::1]:443?" + baseQuery +
				"#node",
		},
		{
			name:   "hash in remark cannot truncate the fragment",
			remark: "edge#1",
			now:    testNow,
			want: "vless://2c08df10-4ef4-4ab9-95c6-cb1e94cdb2ff@192.0.2.1:443?" + baseQuery +
				"#edge%231",
		},
		{
			name:    "expired relay fails when now is set",
			remark:  "node",
			now:     testNow,
			mutate:  func(r *brokerapi.RelayDescriptor) { r.ExpiresAt = testNow.Add(-time.Minute) },
			wantErr: "expired",
		},
		{
			name:   "expired relay allowed when now is zero (include-expired)",
			remark: "relay_abc123",
			now:    time.Time{},
			mutate: func(r *brokerapi.RelayDescriptor) {
				r.ExpiresAt = testNow.Add(-time.Minute)
			},
			want: "vless://2c08df10-4ef4-4ab9-95c6-cb1e94cdb2ff@192.0.2.1:443?" + baseQuery +
				"#relay_abc123",
		},
		{
			name:    "non-VLESS protocol",
			remark:  "node",
			now:     testNow,
			mutate:  func(r *brokerapi.RelayDescriptor) { r.Protocol = "trojan" },
			wantErr: "protocol",
		},
		{
			name:    "missing flow",
			remark:  "node",
			now:     testNow,
			mutate:  func(r *brokerapi.RelayDescriptor) { r.Flow = "" },
			wantErr: "no flow",
		},
		{
			name:    "missing endpoint",
			remark:  "node",
			now:     testNow,
			mutate:  func(r *brokerapi.RelayDescriptor) { r.PublicHost = "" },
			wantErr: "no public endpoint",
		},
		{
			name:    "missing Reality key",
			remark:  "node",
			now:     testNow,
			mutate:  func(r *brokerapi.RelayDescriptor) { r.RealityPublicKey = "" },
			wantErr: "identity fields",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			relay := testRelay()
			if test.mutate != nil {
				test.mutate(&relay)
			}
			got, err := BuildVLESSURI(relay, test.remark, test.now)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("BuildVLESSURI = %q, %v; want error containing %q", got, err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("BuildVLESSURI: %v", err)
			}
			if got != test.want {
				t.Fatalf("BuildVLESSURI = %s\nwant        %s", got, test.want)
			}
		})
	}
}

// shareURI is the decode side of the share-link contract: what an
// Xray/sing-box client reads out of the link.
type shareURI struct {
	UUID   string
	Server string
	Port   int
	Params url.Values
	Remark string
}

// parseShareURI splits a vless:// link the way the target clients do:
// user@host:port, query params, and the unescaped #fragment remark.
func parseShareURI(link string) (shareURI, error) {
	var uri shareURI
	rest, ok := strings.CutPrefix(link, "vless://")
	if !ok {
		return uri, fmt.Errorf("not a vless link: %q", link)
	}
	var fragment string
	if hash := strings.IndexByte(rest, '#'); hash >= 0 {
		fragment, rest = rest[hash+1:], rest[:hash]
	}
	authority, query, _ := strings.Cut(rest, "?")
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return uri, fmt.Errorf("missing uuid in %q", link)
	}
	uri.UUID = authority[:at]
	host, portString, err := net.SplitHostPort(authority[at+1:])
	if err != nil {
		return uri, fmt.Errorf("endpoint %q: %v", authority[at+1:], err)
	}
	uri.Server = host
	port, err := strconv.Atoi(portString)
	if err != nil {
		return uri, fmt.Errorf("port %q: %v", portString, err)
	}
	uri.Port = port
	uri.Params, err = url.ParseQuery(query)
	if err != nil {
		return uri, fmt.Errorf("query %q: %v", query, err)
	}
	uri.Remark, err = url.PathUnescape(fragment)
	if err != nil {
		return uri, fmt.Errorf("fragment %q: %v", fragment, err)
	}
	return uri, nil
}

// TestBuildVLESSURIRoundTripsThroughQuery guarantees the link a user pastes
// into an Xray/sing-box client parses back into the fields the openrung
// client itself would use: decode the URI, check every value against the
// descriptor.
func TestBuildVLESSURIRoundTripsThroughQuery(t *testing.T) {
	relay := testRelay()
	link, err := BuildVLESSURI(relay, "  spaced  remark ", testNow)
	if err != nil {
		t.Fatalf("BuildVLESSURI: %v", err)
	}

	uri, err := parseShareURI(link)
	if err != nil {
		t.Fatalf("link did not parse back: %v", err)
	}

	if uri.UUID != relay.ClientID {
		t.Errorf("uuid = %q, want %q", uri.UUID, relay.ClientID)
	}
	if uri.Server != relay.PublicHost || uri.Port != relay.PublicPort {
		t.Errorf("endpoint = %s:%d, want %s:%d", uri.Server, uri.Port, relay.PublicHost, relay.PublicPort)
	}
	want := map[string]string{
		"type": "tcp", "security": "reality", "sni": relay.ServerName,
		"pbk": relay.RealityPublicKey, "sid": relay.ShortID,
		"fp": "chrome", "flow": relay.Flow, "encryption": "none",
	}
	for key, value := range want {
		if got := uri.Params.Get(key); got != value {
			t.Errorf("query %s = %q, want %q", key, got, value)
		}
	}
	if uri.Remark != "  spaced  remark " {
		t.Errorf("remark = %q, want %q", uri.Remark, "  spaced  remark ")
	}
}

func TestLoadRelaysFromFile(t *testing.T) {
	dir := t.TempDir()

	// 1. RelayListResponse wrapper
	wrappedPath := filepath.Join(dir, "wrapped.json")
	if err := os.WriteFile(wrappedPath, []byte(`{
		"count": 1,
		"server_time": "2026-09-08T12:00:00Z",
		"not_after": "2026-09-08T12:30:00Z",
		"channel": "api",
		"relays": [{
			"id": "relay-1",
			"public_host": "192.0.2.1",
			"public_port": 443,
			"protocol": "vless-reality-vision",
			"client_id": "c1",
			"reality_public_key": "k1",
			"short_id": "s1",
			"server_name": "example.com",
			"flow": "xtls-rprx-vision",
			"exit_mode": "direct",
			"expires_at": "2026-09-08T13:00:00Z"
		}]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	relays, err := loadRelaysFromFile(wrappedPath)
	if err != nil || len(relays) != 1 || relays[0].ID != "relay-1" {
		t.Fatalf("load wrapped: got %v, err %v", relays, err)
	}

	// 2. Bare slice
	slicePath := filepath.Join(dir, "slice.json")
	if err := os.WriteFile(slicePath, []byte(`[{
		"id": "relay-2",
		"public_host": "192.0.2.2",
		"public_port": 443,
		"protocol": "vless-reality-vision",
		"client_id": "c2",
		"reality_public_key": "k2",
		"short_id": "s2",
		"server_name": "example.com",
		"flow": "xtls-rprx-vision",
		"exit_mode": "direct",
		"expires_at": "2026-09-08T13:00:00Z"
	}]`), 0o600); err != nil {
		t.Fatal(err)
	}

	relays, err = loadRelaysFromFile(slicePath)
	if err != nil || len(relays) != 1 || relays[0].ID != "relay-2" {
		t.Fatalf("load slice: got %v, err %v", relays, err)
	}

	// 3. Single object
	singlePath := filepath.Join(dir, "single.json")
	if err := os.WriteFile(singlePath, []byte(`{
		"id": "relay-3",
		"public_host": "192.0.2.3",
		"public_port": 443,
		"protocol": "vless-reality-vision",
		"client_id": "c3",
		"reality_public_key": "k3",
		"short_id": "s3",
		"server_name": "example.com",
		"flow": "xtls-rprx-vision",
		"exit_mode": "direct",
		"expires_at": "2026-09-08T13:00:00Z"
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	relays, err = loadRelaysFromFile(singlePath)
	if err != nil || len(relays) != 1 || relays[0].ID != "relay-3" {
		t.Fatalf("load single: got %v, err %v", relays, err)
	}
}
