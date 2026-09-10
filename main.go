// SPDX-License-Identifier: GPL-3.0-or-later
//
// openrung2vless extracts VLESS+Reality endpoints from an OpenRung broker's
// signed relay directory or local JSON files and renders them as a
// Clash.Meta (mihomo) YAML config (default) or vless:// share links
// (-format vless). It speaks the broker API through the brokerapi module, so
// live responses are Ed25519-verified before a single field is read; the
// endpoints printed here are exactly what the openrung client would dial.
// Nodes are named "(country flag emoji) country/region name" from the
// broker-resolved geo fields, numbered when several share one country.

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/openrung/openrung/brokerapi"
)

const (
	appName      = "openrung2vless"
	defaultLimit = 10
	// fetchTimeout bounds the whole discovery race (stagger included).
	fetchTimeout = 60 * time.Second
)

// Output formats accepted by -format.
const (
	formatClash = "clash" // Clash.Meta (mihomo) YAML config
	formatVLESS = "vless" // one vless:// share link per relay
)

type options struct {
	broker         string
	limit          int
	file           string
	format         string
	includeExpired bool
}

func parseArgs(args []string) (options, error) {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: %s [flags]\n\nExtracts VLESS+Reality relays from an OpenRung broker or relay JSON file\nand prints a Clash.Meta YAML config (default) or vless:// share links.\n\nFlags:\n", appName)
		fs.PrintDefaults()
	}
	cfg := options{}
	fs.StringVar(&cfg.broker, "broker", "", "broker base URL override; empty races the built-in HTTPS fronts")
	fs.IntVar(&cfg.limit, "limit", defaultLimit, "relay candidates to request from the broker")
	fs.StringVar(&cfg.file, "file", "", "path to local relay list JSON file (or - for stdin)")
	fs.StringVar(&cfg.format, "format", formatClash, "output format: clash (YAML config) or vless (share links)")
	fs.BoolVar(&cfg.includeExpired, "include-expired", false, "include relays past their expiration timestamp")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	switch cfg.format {
	case formatClash, formatVLESS:
	default:
		return options{}, fmt.Errorf("unknown -format %q (want %q or %q)", cfg.format, formatClash, formatVLESS)
	}
	return cfg, nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, appName+":", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, err := parseArgs(args)
	if err != nil {
		return err
	}

	relays, err := loadRelays(cfg)
	if err != nil {
		return err
	}

	var now time.Time
	if !cfg.includeExpired {
		now = time.Now()
	}

	// Filter before naming so the " 01" sequence suffixes have no gaps left
	// by skipped relays.
	var kept []brokerapi.RelayDescriptor
	for _, relay := range relays {
		if err := validateRelay(relay, now); err != nil {
			fmt.Fprintf(os.Stderr, "skip %s: %v\n", relay.ID, err)
			continue
		}
		kept = append(kept, relay)
	}
	if len(kept) == 0 {
		return fmt.Errorf("no extractable VLESS relays among the %d entries", len(relays))
	}
	names := uniqueNodeNames(kept)

	switch cfg.format {
	case formatClash:
		doc, err := BuildClashConfig(kept, names, now)
		if err != nil {
			return err
		}
		fmt.Print(doc)
	default: // formatVLESS
		for i, relay := range kept {
			link, err := BuildVLESSURI(relay, names[i], now)
			if err != nil {
				return err
			}
			fmt.Println(link)
		}
	}
	return nil
}

func loadRelays(cfg options) ([]brokerapi.RelayDescriptor, error) {
	if cfg.file != "" {
		return loadRelaysFromFile(cfg.file)
	}

	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()

	// Like the openrung CLI (connectcore.PlatformCLI): no platform header,
	// tool identity in the app-version header only.
	api := brokerapi.NewClient(nil, brokerapi.Options{AppVersion: appName})

	list, err := fetchRelayList(ctx, api, cfg)
	if err != nil {
		return nil, err
	}

	var response brokerapi.RelayListResponse
	if err := json.Unmarshal(list.JSON(), &response); err != nil {
		return nil, fmt.Errorf("decode verified relay list: %w", err)
	}
	return response.Relays, nil
}

func loadRelaysFromFile(path string) ([]brokerapi.RelayDescriptor, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, fmt.Errorf("read file %s: %w", path, err)
	}

	// 1. Try decoding as RelayListResponse (signed body shape)
	var listResp brokerapi.RelayListResponse
	if err := json.Unmarshal(data, &listResp); err == nil && len(listResp.Relays) > 0 {
		return listResp.Relays, nil
	}

	// 2. Try decoding as slice of RelayDescriptor
	var slice []brokerapi.RelayDescriptor
	if err := json.Unmarshal(data, &slice); err == nil && len(slice) > 0 {
		return slice, nil
	}

	// 3. Try decoding as a single RelayDescriptor
	var single brokerapi.RelayDescriptor
	if err := json.Unmarshal(data, &single); err == nil && single.ClientID != "" {
		return []brokerapi.RelayDescriptor{single}, nil
	}

	return nil, fmt.Errorf("could not parse %s as relay directory JSON", path)
}

// fetchRelayList resolves the discovery endpoint the way the openrung client
// does: an explicit -broker is a single deterministic endpoint (scripts
// depend on that), while an empty one races the built-in HTTPS fronts via the
// same brokerapi.BrokerCandidates/FirstReachable policy the connect path uses.
func fetchRelayList(ctx context.Context, api *brokerapi.Client, cfg options) (brokerapi.RelayList, error) {
	if strings.TrimSpace(cfg.broker) != "" {
		return api.ListRelays(ctx, cfg.broker, brokerapi.ListOptions{Limit: cfg.limit})
	}
	fetch, err := api.FirstReachable(ctx, brokerapi.BrokerCandidates(""), brokerapi.ListOptions{Limit: cfg.limit})
	if err != nil {
		return brokerapi.RelayList{}, err
	}
	fmt.Fprintf(os.Stderr, "broker front: %s\n", fetch.BrokerURL)
	return fetch.RelayList, nil
}
