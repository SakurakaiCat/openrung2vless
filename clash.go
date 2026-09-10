// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/openrung/openrung/brokerapi"
	"gopkg.in/yaml.v3"
)

// yamlEmojiEscape matches the \UXXXXXXXX escapes yaml.v3 emits for regional
// indicator runes: its printable-rune table predates flag emoji, so names
// like "🇯🇵 日本" would otherwise render as "\U0001F1EF\U0001F1F5 日本".
var yamlEmojiEscape = regexp.MustCompile(`\\U[0-9A-Fa-f]{8}`)

// unwrapEmojiEscapes substitutes those escape sequences with the literal
// emoji, which stay valid inside the same double-quoted flow scalars (the
// document is UTF-8 throughout) and a proxy list nobody can read is useless.
// relay fields that feed the document (UUID, keys, hosts, SNI) are ASCII, so
// the only \U escapes present are the ones this pass exists to revert.
func unwrapEmojiEscapes(doc string) string {
	return yamlEmojiEscape.ReplaceAllStringFunc(doc, func(esc string) string {
		n, err := strconv.ParseUint(esc[2:], 16, 32)
		if err != nil || !utf8.ValidRune(rune(n)) {
			return esc
		}
		return string(rune(n))
	})
}

// clashRealityOpts is the mihomo "reality-opts" block of a VLESS outbound.
type clashRealityOpts struct {
	PublicKey string `yaml:"public-key"`
	ShortID   string `yaml:"short-id"`
}

// clashProxy is one mihomo/Clash.Meta VLESS+Reality outbound. The field set
// mirrors the sing-box outbound the openrung client builds for the same
// relay, the same contract BuildVLESSURI documents for share links.
type clashProxy struct {
	Name              string           `yaml:"name"`
	Type              string           `yaml:"type"`
	Server            string           `yaml:"server"`
	Port              int              `yaml:"port"`
	UUID              string           `yaml:"uuid"`
	Network           string           `yaml:"network"`
	TLS               bool             `yaml:"tls"`
	UDP               bool             `yaml:"udp"`
	Flow              string           `yaml:"flow"`
	ServerName        string           `yaml:"servername"`
	ClientFingerprint string           `yaml:"client-fingerprint"`
	RealityOpts       clashRealityOpts `yaml:"reality-opts"`
}

// clashProxyGroup is the select group a user picks from in the UI. It
// contains every node, then DIRECT as the no-proxy fallback.
type clashProxyGroup struct {
	Name    string   `yaml:"name"`
	Type    string   `yaml:"type"`
	Proxies []string `yaml:"proxies"`
}

// clashConfig is the top-level document. The listener defaults (mixed-port,
// no LAN, rule mode) match a stock Clash desktop profile so the generated
// file works as a complete config, not just a proxy list.
type clashConfig struct {
	MixedPort   int               `yaml:"mixed-port"`
	AllowLAN    bool              `yaml:"allow-lan"`
	Mode        string            `yaml:"mode"`
	LogLevel    string            `yaml:"log-level"`
	Proxies     []clashProxy      `yaml:"proxies"`
	ProxyGroups []clashProxyGroup `yaml:"proxy-groups"`
}

// clashGroupName is the select group containing every generated node.
const clashGroupName = "PROXY"

// clashDirect is the built-in no-proxy outbound offered as group fallback.
const clashDirect = "DIRECT"

// BuildClashConfig renders verified relays as a Clash.Meta (mihomo) YAML
// config: one vless proxy per relay plus a select group referencing all of
// them. names must come from uniqueNodeNames so the group can reference each
// proxy unambiguously; len(names) must match len(relays).
func BuildClashConfig(relays []brokerapi.RelayDescriptor, names []string, now time.Time) (string, error) {
	if len(relays) != len(names) {
		return "", fmt.Errorf("got %d relays but %d names", len(relays), len(names))
	}

	cfg := clashConfig{
		MixedPort: 7890,
		AllowLAN:  false,
		Mode:      "rule",
		LogLevel:  "info",
		Proxies:   make([]clashProxy, 0, len(relays)),
	}
	groupMembers := make([]string, 0, len(relays)+1)
	for i, relay := range relays {
		if err := validateRelay(relay, now); err != nil {
			return "", err
		}
		cfg.Proxies = append(cfg.Proxies, clashProxy{
			Name:              names[i],
			Type:              "vless",
			Server:            strings.Trim(relay.PublicHost, "[]"),
			Port:              relay.PublicPort,
			UUID:              relay.ClientID,
			Network:           "tcp",
			TLS:               true,
			UDP:               true,
			Flow:              relay.Flow,
			ServerName:        relay.ServerName,
			ClientFingerprint: vlessFingerprint,
			RealityOpts: clashRealityOpts{
				PublicKey: relay.RealityPublicKey,
				ShortID:   relay.ShortID,
			},
		})
		groupMembers = append(groupMembers, names[i])
	}
	groupMembers = append(groupMembers, clashDirect)
	cfg.ProxyGroups = []clashProxyGroup{{
		Name:    clashGroupName,
		Type:    "select",
		Proxies: groupMembers,
	}}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&cfg); err != nil {
		return "", fmt.Errorf("marshal clash config: %w", err)
	}
	if err := enc.Close(); err != nil {
		return "", fmt.Errorf("marshal clash config: %w", err)
	}
	return unwrapEmojiEscapes(buf.String()), nil
}
