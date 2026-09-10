// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/openrung/openrung/brokerapi"
	"gopkg.in/yaml.v3"
)

// clashDoc mirrors what a mihomo client reads out of the generated config.
type clashDoc struct {
	MixedPort int `yaml:"mixed-port"`
	Proxies   []struct {
		Name              string `yaml:"name"`
		Type              string `yaml:"type"`
		Server            string `yaml:"server"`
		Port              int    `yaml:"port"`
		UUID              string `yaml:"uuid"`
		Network           string `yaml:"network"`
		TLS               bool   `yaml:"tls"`
		UDP               bool   `yaml:"udp"`
		Flow              string `yaml:"flow"`
		ServerName        string `yaml:"servername"`
		ClientFingerprint string `yaml:"client-fingerprint"`
		RealityOpts       struct {
			PublicKey string `yaml:"public-key"`
			ShortID   string `yaml:"short-id"`
		} `yaml:"reality-opts"`
	} `yaml:"proxies"`
	ProxyGroups []struct {
		Name    string   `yaml:"name"`
		Type    string   `yaml:"type"`
		Proxies []string `yaml:"proxies"`
	} `yaml:"proxy-groups"`
}

func decodeClashDoc(t *testing.T, doc string) clashDoc {
	t.Helper()
	var decoded clashDoc
	if err := yaml.Unmarshal([]byte(doc), &decoded); err != nil {
		t.Fatalf("generated config is not valid YAML: %v\n%s", err, doc)
	}
	return decoded
}

// TestBuildClashConfig guarantees the YAML a user imports into mihomo parses
// back into the endpoint, identity, and name of every rendered relay.
func TestBuildClashConfig(t *testing.T) {
	jp := testRelay()
	jp.CountryCode = "JP"
	us := testRelay()
	us.CountryCode = "US"
	us.PublicHost = "198.51.100.7"

	relays := []brokerapi.RelayDescriptor{jp, us}
	names := uniqueNodeNames(relays)
	doc, err := BuildClashConfig(relays, names, testNow)
	if err != nil {
		t.Fatalf("BuildClashConfig: %v", err)
	}

	decoded := decodeClashDoc(t, doc)
	if len(decoded.Proxies) != 2 {
		t.Fatalf("got %d proxies, want 2", len(decoded.Proxies))
	}

	// Regional indicators must survive as literal emoji: yaml.v3 escapes them
	// as \UXXXXXXXX because its printable-rune table predates flags, and a
	// proxy list nobody can read is a regression, not a formatting choice.
	if !strings.Contains(doc, `name: "🇯🇵 日本"`) {
		t.Errorf("config does not show the literal flag name:\n%s", doc)
	}

	proxy := decoded.Proxies[0]
	if proxy.Name != "🇯🇵 日本" {
		t.Errorf("name = %q, want %q", proxy.Name, "🇯🇵 日本")
	}
	if proxy.Type != "vless" || proxy.Network != "tcp" {
		t.Errorf("type/network = %q/%q, want vless/tcp", proxy.Type, proxy.Network)
	}
	if proxy.Server != jp.PublicHost || proxy.Port != jp.PublicPort {
		t.Errorf("endpoint = %s:%d, want %s:%d", proxy.Server, proxy.Port, jp.PublicHost, jp.PublicPort)
	}
	if proxy.UUID != jp.ClientID {
		t.Errorf("uuid = %q, want %q", proxy.UUID, jp.ClientID)
	}
	if !proxy.TLS || !proxy.UDP {
		t.Errorf("tls/udp = %v/%v, want true/true", proxy.TLS, proxy.UDP)
	}
	if proxy.Flow != jp.Flow {
		t.Errorf("flow = %q, want %q", proxy.Flow, jp.Flow)
	}
	if proxy.ServerName != jp.ServerName {
		t.Errorf("servername = %q, want %q", proxy.ServerName, jp.ServerName)
	}
	if proxy.ClientFingerprint != "chrome" {
		t.Errorf("client-fingerprint = %q, want chrome", proxy.ClientFingerprint)
	}
	if proxy.RealityOpts.PublicKey != jp.RealityPublicKey {
		t.Errorf("public-key = %q, want %q", proxy.RealityOpts.PublicKey, jp.RealityPublicKey)
	}
	if proxy.RealityOpts.ShortID != jp.ShortID {
		t.Errorf("short-id = %q, want %q", proxy.RealityOpts.ShortID, jp.ShortID)
	}

	if len(decoded.ProxyGroups) != 1 {
		t.Fatalf("got %d proxy groups, want 1", len(decoded.ProxyGroups))
	}
	group := decoded.ProxyGroups[0]
	if group.Type != "select" {
		t.Errorf("group type = %q, want select", group.Type)
	}
	wantMembers := []string{"🇯🇵 日本", "🇺🇸 美国", "DIRECT"}
	if len(group.Proxies) != len(wantMembers) {
		t.Fatalf("group members = %v, want %v", group.Proxies, wantMembers)
	}
	for i := range wantMembers {
		if group.Proxies[i] != wantMembers[i] {
			t.Errorf("group member %d = %q, want %q", i, group.Proxies[i], wantMembers[i])
		}
	}
}

// TestBuildClashConfigIPv6 covers the bracketed-host edge: mihomo wants the
// bare address (it brackets when dialing), unlike the share-link authority.
func TestBuildClashConfigIPv6(t *testing.T) {
	relay := testRelay()
	relay.PublicHost = "[2001:db8::1]"

	doc, err := BuildClashConfig([]brokerapi.RelayDescriptor{relay}, []string{"node"}, testNow)
	if err != nil {
		t.Fatalf("BuildClashConfig: %v", err)
	}
	decoded := decodeClashDoc(t, doc)
	if decoded.Proxies[0].Server != "2001:db8::1" {
		t.Errorf("server = %q, want %q", decoded.Proxies[0].Server, "2001:db8::1")
	}
}

func TestBuildClashConfigRejectsInvalidInput(t *testing.T) {
	if _, err := BuildClashConfig([]brokerapi.RelayDescriptor{testRelay()}, nil, testNow); err == nil {
		t.Fatal("expected error on relay/name count mismatch")
	}

	expired := testRelay()
	expired.ExpiresAt = testNow.Add(-time.Hour)
	if _, err := BuildClashConfig([]brokerapi.RelayDescriptor{expired}, []string{"node"}, testNow); err == nil ||
		!strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expiry error, got %v", err)
	}
}
