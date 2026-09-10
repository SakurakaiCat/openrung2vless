// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"testing"

	"github.com/openrung/openrung/brokerapi"
)

func TestNodeName(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*brokerapi.RelayDescriptor)
		want   string
	}{
		{
			name:   "US code maps to Chinese name",
			mutate: func(r *brokerapi.RelayDescriptor) { r.CountryCode = "US" },
			want:   "🇺🇸 美国",
		},
		{
			name:   "JP code maps to Chinese name",
			mutate: func(r *brokerapi.RelayDescriptor) { r.CountryCode = "JP" },
			want:   "🇯🇵 日本",
		},
		{
			name:   "SG code maps to Chinese name",
			mutate: func(r *brokerapi.RelayDescriptor) { r.CountryCode = "SG" },
			want:   "🇸🇬 新加坡",
		},
		{
			name:   "KR code maps to Chinese name",
			mutate: func(r *brokerapi.RelayDescriptor) { r.CountryCode = "KR" },
			want:   "🇰🇷 韩国",
		},
		{
			name:   "DE code maps to Chinese name",
			mutate: func(r *brokerapi.RelayDescriptor) { r.CountryCode = "DE" },
			want:   "🇩🇪 德国",
		},
		{
			name:   "FR code maps to Chinese name",
			mutate: func(r *brokerapi.RelayDescriptor) { r.CountryCode = "FR" },
			want:   "🇫🇷 法国",
		},
		{
			name:   "GB code maps to Chinese name",
			mutate: func(r *brokerapi.RelayDescriptor) { r.CountryCode = "GB" },
			want:   "🇬🇧 英国",
		},
		{
			name:   "lowercase code is accepted",
			mutate: func(r *brokerapi.RelayDescriptor) { r.CountryCode = "jp" },
			want:   "🇯🇵 日本",
		},
		{
			name: "code outside the table keeps the flag and uses the broker country",
			mutate: func(r *brokerapi.RelayDescriptor) {
				r.CountryCode = "NL"
				r.Country = "Netherlands"
			},
			want: "🇳🇱 Netherlands",
		},
		{
			name:   "code outside the table without a country falls back to the code",
			mutate: func(r *brokerapi.RelayDescriptor) { r.CountryCode = "NL" },
			want:   "🇳🇱 NL",
		},
		{
			name:   "country without a code gets no flag",
			mutate: func(r *brokerapi.RelayDescriptor) { r.Country = "Atlantis" },
			want:   "Atlantis",
		},
		{
			name:   "no geo falls back to label",
			mutate: func(r *brokerapi.RelayDescriptor) { r.Label = "edge-1" },
			want:   "edge-1",
		},
		{
			name:   "no geo and no label falls back to ID",
			mutate: nil,
			want:   "relay_abc123",
		},
		{
			name: "unusable code is ignored",
			mutate: func(r *brokerapi.RelayDescriptor) {
				r.CountryCode = "J1"
				r.Label = "edge-1"
			},
			want: "edge-1",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			relay := testRelay()
			if test.mutate != nil {
				test.mutate(&relay)
			}
			if got := nodeName(relay); got != test.want {
				t.Fatalf("nodeName = %q, want %q", got, test.want)
			}
		})
	}
}

func TestUniqueNodeNames(t *testing.T) {
	relayWith := func(code string) brokerapi.RelayDescriptor {
		r := testRelay()
		r.CountryCode = code
		return r
	}

	t.Run("lone relays keep bare names", func(t *testing.T) {
		got := uniqueNodeNames([]brokerapi.RelayDescriptor{relayWith("JP"), relayWith("US")})
		want := []string{"🇯🇵 日本", "🇺🇸 美国"}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("names[%d] = %q, want %q", i, got[i], want[i])
			}
		}
	})

	t.Run("shared countries get sequence suffixes", func(t *testing.T) {
		got := uniqueNodeNames([]brokerapi.RelayDescriptor{
			relayWith("JP"), relayWith("JP"), relayWith("US"),
		})
		want := []string{"🇯🇵 日本 01", "🇯🇵 日本 02", "🇺🇸 美国"}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("names[%d] = %q, want %q", i, got[i], want[i])
			}
		}
	})
}
