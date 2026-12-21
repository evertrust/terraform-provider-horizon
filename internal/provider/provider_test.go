// Copyright 2022-2026 EVERTRUST
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	horizon "github.com/evertrust/horizon-go/v2"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

var _ provider.ProviderWithValidateConfig = &HorizonProvider{}

func rawConfig(t *testing.T, typ tftypes.Type, values map[string]tftypes.Value) tftypes.Value {
	t.Helper()
	objType, ok := typ.(tftypes.Object)
	if !ok {
		t.Fatalf("schema type is %T, want tftypes.Object", typ)
	}
	attrs := make(map[string]tftypes.Value, len(objType.AttributeTypes))
	for name, attrType := range objType.AttributeTypes {
		attrs[name] = tftypes.NewValue(attrType, nil)
	}
	for name, value := range values {
		if _, ok := objType.AttributeTypes[name]; !ok {
			t.Fatalf("attribute %q is not part of the schema", name)
		}
		attrs[name] = value
	}
	return tftypes.NewValue(objType, attrs)
}

func str(v string) tftypes.Value { return tftypes.NewValue(tftypes.String, v) }

func containsWarningSummary(diags diag.Diagnostics, want string) bool {
	for _, d := range diags.Warnings() {
		if d.Summary() == want {
			return true
		}
	}
	return false
}

func TestProviderValidateConfig(t *testing.T) {
	ctx := context.Background()
	p := &HorizonProvider{}

	var schemaResp provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &schemaResp)
	schemaType := schemaResp.Schema.Type().TerraformType(ctx)

	tests := []struct {
		name        string
		values      map[string]tftypes.Value
		wantError   string
		wantWarning string
	}{
		{
			name:   "username and password",
			values: map[string]tftypes.Value{"username": str("admin"), "password": str("secret")},
		},
		{
			name:   "client certificate and key",
			values: map[string]tftypes.Value{"client_cert_pem": str("cert"), "client_key_pem": str("key")},
		},
		{
			name:      "no authentication method",
			values:    map[string]tftypes.Value{"endpoint": str("https://horizon.example")},
			wantError: "No authentication method provided",
		},
		{
			name:      "username without password",
			values:    map[string]tftypes.Value{"username": str("admin")},
			wantError: "Password is required when username is provided.",
		},
		{
			name:      "password alone is not an authentication method",
			values:    map[string]tftypes.Value{"password": str("secret")},
			wantError: "No authentication method provided",
		},
		{
			name:      "username with client certificate",
			values:    map[string]tftypes.Value{"username": str("admin"), "password": str("secret"), "client_cert_pem": str("cert")},
			wantError: "Client certificate is not supported when username is provided.",
		},
		{
			name:      "username with client key",
			values:    map[string]tftypes.Value{"username": str("admin"), "password": str("secret"), "client_key_pem": str("key")},
			wantError: "Client key is not supported when username is provided.",
		},
		{
			name:      "client certificate without key",
			values:    map[string]tftypes.Value{"client_cert_pem": str("cert")},
			wantError: "client_key_pem is required when client_cert_pem is provided.",
		},
		{
			name:      "client certificate with password",
			values:    map[string]tftypes.Value{"client_cert_pem": str("cert"), "client_key_pem": str("key"), "password": str("secret")},
			wantError: "Password is not supported when client_cert_pem is provided.",
		},
		{
			name: "skip_tls_verify with ca_bundle_pem warns",
			values: map[string]tftypes.Value{
				"username":        str("admin"),
				"password":        str("secret"),
				"skip_tls_verify": tftypes.NewValue(tftypes.Bool, true),
				"ca_bundle_pem":   str("bundle"),
			},
			wantWarning: "skip_tls_verify is not recommended when ca_bundle_pem is provided.",
		},
		{
			name: "skip_tls_verify false with ca_bundle_pem does not warn",
			values: map[string]tftypes.Value{
				"username":        str("admin"),
				"password":        str("secret"),
				"skip_tls_verify": tftypes.NewValue(tftypes.Bool, false),
				"ca_bundle_pem":   str("bundle"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := provider.ValidateConfigRequest{
				Config: tfsdk.Config{Raw: rawConfig(t, schemaType, tt.values), Schema: schemaResp.Schema},
			}
			var resp provider.ValidateConfigResponse
			p.ValidateConfig(ctx, req, &resp)

			if tt.wantError == "" && resp.Diagnostics.HasError() {
				t.Fatalf("unexpected errors: %v", resp.Diagnostics.Errors())
			}
			if tt.wantError != "" && !containsErrorSummary(resp.Diagnostics, tt.wantError) {
				t.Fatalf("expected error %q, got %v", tt.wantError, resp.Diagnostics)
			}
			if tt.wantWarning == "" && resp.Diagnostics.WarningsCount() > 0 {
				t.Fatalf("unexpected warnings: %v", resp.Diagnostics.Warnings())
			}
			if tt.wantWarning != "" && !containsWarningSummary(resp.Diagnostics, tt.wantWarning) {
				t.Fatalf("expected warning %q, got %v", tt.wantWarning, resp.Diagnostics)
			}
		})
	}
}

// selfSignedPEM returns a self-signed certificate and its private key, PEM
// encoded. It serves both as a CA bundle and as a client certificate.
func selfSignedPEM(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "provider test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

func errorOn(diags diag.Diagnostics, summary string, attr path.Path) bool {
	for _, d := range diags.Errors() {
		if d.Summary() != summary {
			continue
		}
		withPath, ok := d.(diag.DiagnosticWithPath)
		return ok && withPath.Path().Equal(attr)
	}
	return false
}

func TestProviderConfigure(t *testing.T) {
	ctx := context.Background()
	p := &HorizonProvider{}

	var schemaResp provider.SchemaResponse
	p.Schema(ctx, provider.SchemaRequest{}, &schemaResp)
	schemaType := schemaResp.Schema.Type().TerraformType(ctx)

	certPEM, keyPEM := selfSignedPEM(t)
	withPassword := func(values map[string]tftypes.Value) map[string]tftypes.Value {
		values["username"] = str("admin")
		values["password"] = str("secret")
		return values
	}

	tests := []struct {
		name      string
		values    map[string]tftypes.Value
		wantURL   string
		wantError string
		wantPath  path.Path // empty when the error is not tied to an attribute
		// wantNoClient is a configuration with unknown values: no error, and
		// no client until the values are known.
		wantNoClient bool
	}{
		{
			name:    "username and password",
			values:  withPassword(map[string]tftypes.Value{"endpoint": str("https://horizon.example")}),
			wantURL: "https://horizon.example",
		},
		{
			name:    "client certificate and key",
			values:  map[string]tftypes.Value{"endpoint": str("https://horizon.example"), "client_cert_pem": str(certPEM), "client_key_pem": str(keyPEM)},
			wantURL: "https://horizon.example",
		},
		{
			name:    "http endpoint with a trailing slash keeps its scheme",
			values:  withPassword(map[string]tftypes.Value{"endpoint": str("http://horizon.example/")}),
			wantURL: "http://horizon.example",
		},
		{
			name: "valid CA bundle, skip verify and proxy",
			values: withPassword(map[string]tftypes.Value{
				"endpoint":        str("https://horizon.example"),
				"ca_bundle_pem":   str(certPEM),
				"skip_tls_verify": tftypes.NewValue(tftypes.Bool, true),
				"proxy":           str("http://proxy.example:3128"),
			}),
			wantURL: "https://horizon.example",
		},
		{
			name:      "invalid CA bundle",
			values:    withPassword(map[string]tftypes.Value{"endpoint": str("https://horizon.example"), "ca_bundle_pem": str("not a certificate")}),
			wantError: "Invalid CA bundle",
			wantPath:  path.Root("ca_bundle_pem"),
		},
		{
			name:      "endpoint without scheme",
			values:    withPassword(map[string]tftypes.Value{"endpoint": str("horizon.example")}),
			wantError: "Invalid endpoint URL",
			wantPath:  path.Root("endpoint"),
		},
		{
			name:      "endpoint with an unsupported scheme",
			values:    withPassword(map[string]tftypes.Value{"endpoint": str("ftp://horizon.example")}),
			wantError: "Invalid endpoint URL",
			wantPath:  path.Root("endpoint"),
		},
		{
			name:      "proxy without scheme",
			values:    withPassword(map[string]tftypes.Value{"endpoint": str("https://horizon.example"), "proxy": str("proxy.example")}),
			wantError: "Invalid proxy URL",
			wantPath:  path.Root("proxy"),
		},
		{
			name:      "client key not matching the certificate",
			values:    map[string]tftypes.Value{"endpoint": str("https://horizon.example"), "client_cert_pem": str(certPEM), "client_key_pem": str("not a key")},
			wantError: "Failed to load TLS certificate",
			wantPath:  path.Root("client_cert_pem"),
		},
		{
			name:      "empty username",
			values:    map[string]tftypes.Value{"endpoint": str("https://horizon.example"), "username": str(""), "password": str("secret")},
			wantError: "Incomplete credentials",
		},
		{
			name:      "username without password",
			values:    map[string]tftypes.Value{"endpoint": str("https://horizon.example"), "username": str("admin")},
			wantError: "Password is required when username is provided.",
		},
		{
			name:      "client certificate without key",
			values:    map[string]tftypes.Value{"endpoint": str("https://horizon.example"), "client_cert_pem": str(certPEM)},
			wantError: "client_key_pem is required when client_cert_pem is provided.",
		},
		{
			name:      "no authentication method",
			values:    map[string]tftypes.Value{"endpoint": str("https://horizon.example")},
			wantError: "No authentication method provided",
		},
		{
			name:         "unknown endpoint",
			values:       withPassword(map[string]tftypes.Value{"endpoint": tftypes.NewValue(tftypes.String, tftypes.UnknownValue)}),
			wantNoClient: true,
		},
		{
			name:         "unknown password",
			values:       map[string]tftypes.Value{"endpoint": str("https://horizon.example"), "username": str("admin"), "password": tftypes.NewValue(tftypes.String, tftypes.UnknownValue)},
			wantNoClient: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := provider.ConfigureRequest{
				Config: tfsdk.Config{Raw: rawConfig(t, schemaType, tt.values), Schema: schemaResp.Schema},
			}
			var resp provider.ConfigureResponse
			p.Configure(ctx, req, &resp)

			if tt.wantError != "" {
				if len(tt.wantPath.Steps()) == 0 {
					if !containsErrorSummary(resp.Diagnostics, tt.wantError) {
						t.Fatalf("expected error %q, got %v", tt.wantError, resp.Diagnostics)
					}
				} else if !errorOn(resp.Diagnostics, tt.wantError, tt.wantPath) {
					t.Fatalf("expected error %q on %s, got %v", tt.wantError, tt.wantPath, resp.Diagnostics)
				}
				if resp.ResourceData != nil || resp.DataSourceData != nil || resp.EphemeralResourceData != nil {
					t.Fatal("a client was set despite the error")
				}
				return
			}

			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected errors: %v", resp.Diagnostics.Errors())
			}
			if tt.wantNoClient {
				if resp.ResourceData != nil || resp.DataSourceData != nil || resp.EphemeralResourceData != nil {
					t.Fatal("a client was set from unknown values")
				}
				return
			}
			client, ok := resp.ResourceData.(*horizon.APIClient)
			if !ok {
				t.Fatalf("ResourceData is %T, want *horizon.APIClient", resp.ResourceData)
			}
			if resp.DataSourceData != client || resp.EphemeralResourceData != client {
				t.Fatal("resources, data sources and ephemeral resources do not share the client")
			}
			if got := client.GetConfig().Servers[0].URL; got != tt.wantURL {
				t.Fatalf("server URL %q, want %q", got, tt.wantURL)
			}
		})
	}
}
