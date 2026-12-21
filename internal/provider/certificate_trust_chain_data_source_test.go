// Copyright 2022-2026 EVERTRUST
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"testing"

	"github.com/evertrust/trustcore/trustchain"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
)

// Compile-time assertions that the data source satisfies the framework
// interfaces it advertises (Configure + ValidateConfig).
var (
	_ datasource.DataSource                   = &CertificateTrustChainDataSource{}
	_ datasource.DataSourceWithConfigure      = &CertificateTrustChainDataSource{}
	_ datasource.DataSourceWithValidateConfig = &CertificateTrustChainDataSource{}
)

func TestOrderToHorizon(t *testing.T) {
	want := map[string]string{
		"leaf_to_root":        "ltr",
		"root_to_leaf":        "rtl",
		"issuer_leaf_to_root": "iltr",
		"issuer_root_to_leaf": "irtl",
	}
	if len(orderToHorizon) != len(want) {
		t.Fatalf("orderToHorizon must expose exactly %d entries, got %d", len(want), len(orderToHorizon))
	}
	for in, expected := range want {
		got, ok := orderToHorizon[in]
		if !ok {
			t.Errorf("orderToHorizon missing entry for %q", in)
			continue
		}
		if got != expected {
			t.Errorf("orderToHorizon[%q] = %q, want %q", in, got, expected)
		}
	}
}

// TestTrustChainID pins the id of the data source to its format before the
// move to trustchain.ID: the SHA-256 of chain_pem in lowercase hex. Existing
// states keep the same id as long as this test passes.
func TestTrustChainID(t *testing.T) {
	const leaf = "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----"
	const root = "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----"
	chainPem := leaf + "\n" + root

	const want = "48d86d84773c4c4add70814979fee472516a285e3f6a861e86c9b58b1af65a5d"
	if got := trustchain.ID(chainPem); got != want {
		t.Fatalf("trustchain.ID(chain_pem) = %s, want %s", got, want)
	}
}
