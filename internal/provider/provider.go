// Copyright 2022-2026 EVERTRUST
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"errors"

	horizon "github.com/evertrust/horizon-go/v2"
	"github.com/evertrust/trustcore/horizonclient"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

// Ensure HorizonProvider satisfies various provider interfaces.
var _ provider.Provider = &HorizonProvider{}
var _ provider.ProviderWithEphemeralResources = &HorizonProvider{}

// HorizonProvider defines the provider implementation.
type HorizonProvider struct {
	// version is set to the provider version on release, "dev" when the
	// provider is built and ran locally, and "test" when running acceptance
	// testing.
	version string
}

// horizonProviderModel describes the provider data model.
type horizonProviderModel struct {
	Endpoint      types.String `tfsdk:"endpoint"`
	Username      types.String `tfsdk:"username"`
	Password      types.String `tfsdk:"password"`
	ClientCertPem types.String `tfsdk:"client_cert_pem"`
	ClientKeyPem  types.String `tfsdk:"client_key_pem"`
	SkipTlsVerify types.Bool   `tfsdk:"skip_tls_verify"`
	CaBundlePem   types.String `tfsdk:"ca_bundle_pem"`
	Proxy         types.String `tfsdk:"proxy"`
}

func (p *HorizonProvider) Metadata(ctx context.Context, req provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "horizon"
	resp.Version = p.version
}

func (p *HorizonProvider) Schema(ctx context.Context, req provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "The Horizon provider is used to interact with the Horizon API. It can manage the lifecycle of certificates and other resources.",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				MarkdownDescription: "Horizon URL, with protocol (http:// or https://). A trailing slash is removed. Required.",
				Required:            true,
			},
			"username": schema.StringAttribute{
				MarkdownDescription: "Local account identifier. Required when password is provided.",
				Optional:            true,
			},
			"password": schema.StringAttribute{
				MarkdownDescription: "Local account password. Required when username is provided.",
				Optional:            true,
			},
			"client_cert_pem": schema.StringAttribute{
				MarkdownDescription: "Client certificate to use for authentication. Required when client_key_pem is provided.",
				Optional:            true,
			},
			"client_key_pem": schema.StringAttribute{
				MarkdownDescription: "Private key associated with the client certificate. Required when client_cert_pem is provided.",
				Optional:            true,
			},
			"skip_tls_verify": schema.BoolAttribute{
				MarkdownDescription: "Skip TLS certificate verification. Optional, default to false. Note that this is not recommended in production.",
				Optional:            true,
			},
			"ca_bundle_pem": schema.StringAttribute{
				MarkdownDescription: "PEM-encoded CA bundle to use for TLS certificate verification, replacing the system roots. A bundle with no valid certificate is an error. Optional.",
				Optional:            true,
			},
			"proxy": schema.StringAttribute{
				MarkdownDescription: "HTTP proxy URL to use for requests, with a scheme and a host, such as `http://proxy.example.com:3128`. It replaces `HTTP_PROXY` and `HTTPS_PROXY`; `NO_PROXY` still applies and loopback addresses are never proxied. Optional.",
				Optional:            true,
			},
		},
	}
}

func (p *HorizonProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var data horizonProviderModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// A value known only at apply, such as the output of a resource created
	// in the same run, cannot build a client yet. Leave the client unset:
	// resources that need it report it with clientConfigured.
	if hasUnknownValue(data) {
		tflog.Debug(ctx, "Horizon client not configured: the provider block has unknown values")
		return
	}

	auth, ok := providerAuth(data, &resp.Diagnostics)
	if !ok {
		return
	}

	client, err := horizonclient.New(horizonclient.Options{
		URL:                data.Endpoint.ValueString(),
		Auth:               auth,
		CABundlePEM:        []byte(data.CaBundlePem.ValueString()),
		InsecureSkipVerify: data.SkipTlsVerify.ValueBool(),
		ProxyURL:           data.Proxy.ValueString(),
	})
	if err != nil {
		addClientError(&resp.Diagnostics, err)
		return
	}

	resp.DataSourceData = client
	resp.ResourceData = client
	resp.EphemeralResourceData = client
}

// hasUnknownValue tells whether a value of the provider block is unknown.
func hasUnknownValue(data horizonProviderModel) bool {
	return data.Endpoint.IsUnknown() ||
		data.Username.IsUnknown() ||
		data.Password.IsUnknown() ||
		data.ClientCertPem.IsUnknown() ||
		data.ClientKeyPem.IsUnknown() ||
		data.SkipTlsVerify.IsUnknown() ||
		data.CaBundlePem.IsUnknown() ||
		data.Proxy.IsUnknown()
}

// clientConfigured tells whether client is set, and adds an error when it is
// not: Configure leaves it unset when the provider block has unknown values.
func clientConfigured(client *horizon.APIClient, diags *diag.Diagnostics) bool {
	if client != nil {
		return true
	}
	diags.AddError(
		"Provider not configured",
		"The Horizon client is not configured because the provider block has values that are not known yet, "+
			"such as the output of a resource created in the same run. "+
			"Set these values directly in the provider block, or create the resources they depend on first.",
	)
	return false
}

// providerAuth picks the authentication method of the provider block. The
// provider needs credentials: unlike trustcore, it never builds an anonymous
// client.
func providerAuth(data horizonProviderModel, diags *diag.Diagnostics) (horizonclient.Auth, bool) {
	switch {
	case !data.Username.IsNull():
		if data.Password.IsNull() {
			diags.AddError("Password is required when username is provided.", "")
			return nil, false
		}
		return horizonclient.PasswordAuth(data.Username.ValueString(), data.Password.ValueString()), true
	case !data.ClientCertPem.IsNull():
		if data.ClientKeyPem.IsNull() {
			diags.AddError("client_key_pem is required when client_cert_pem is provided.", "")
			return nil, false
		}
		return horizonclient.ClientCertificatePEMAuth([]byte(data.ClientCertPem.ValueString()), []byte(data.ClientKeyPem.ValueString())), true
	default:
		diags.AddError("No authentication method provided", "Please provide either username/password or client_cert_pem/client_key_pem.")
		return nil, false
	}
}

// addClientError reports an error of horizonclient.New on the provider
// attribute that caused it.
func addClientError(diags *diag.Diagnostics, err error) {
	switch {
	case errors.Is(err, horizonclient.ErrMissingURL),
		errors.Is(err, horizonclient.ErrInvalidURL),
		errors.Is(err, horizonclient.ErrUnsupportedScheme):
		diags.AddAttributeError(path.Root("endpoint"), "Invalid endpoint URL", err.Error())
	case errors.Is(err, horizonclient.ErrInvalidProxyURL):
		diags.AddAttributeError(path.Root("proxy"), "Invalid proxy URL", err.Error())
	case errors.Is(err, horizonclient.ErrInvalidCABundle):
		diags.AddAttributeError(path.Root("ca_bundle_pem"), "Invalid CA bundle", err.Error())
	case errors.Is(err, horizonclient.ErrInvalidClientCertificate):
		diags.AddAttributeError(path.Root("client_cert_pem"), "Failed to load TLS certificate", err.Error())
	case errors.Is(err, horizonclient.ErrMissingCredentials):
		diags.AddError("Incomplete credentials", err.Error())
	default:
		diags.AddError("Failed to create the Horizon client", err.Error())
	}
}

func (p *HorizonProvider) Resources(ctx context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewCertificateResource,
	}
}

func (p *HorizonProvider) DataSources(ctx context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewCertificateTrustChainDataSource,
	}
}

func (p *HorizonProvider) EphemeralResources(ctx context.Context) []func() ephemeral.EphemeralResource {
	return []func() ephemeral.EphemeralResource{
		NewRetrieveCentralizedPkcs12EphemeralResource,
	}
}

func (p HorizonProvider) ValidateConfig(ctx context.Context, req provider.ValidateConfigRequest, resp *provider.ValidateConfigResponse) {
	var data horizonProviderModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if !data.Username.IsNull() {
		// We assume we're in a creds auth mode, so password is required.
		if data.Password.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("username"), "Password is required when username is provided.", "")
			return
		}

		if !data.ClientCertPem.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("client_cert_pem"), "Client certificate is not supported when username is provided.", "")
			return
		}

		if !data.ClientKeyPem.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("client_key_pem"), "Client key is not supported when username is provided.", "")
			return
		}
	} else if !data.ClientCertPem.IsNull() {
		// We assume we're in a cert auth mode, so client_key_pem is required.
		if data.ClientKeyPem.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("client_cert_pem"), "client_key_pem is required when client_cert_pem is provided.", "")
			return
		}

		if !data.Password.IsNull() {
			resp.Diagnostics.AddAttributeError(path.Root("password"), "Password is not supported when client_cert_pem is provided.", "")
			return
		}
	} else {
		resp.Diagnostics.AddError("No authentication method provided", "Please provide either username/password or client_cert_pem/client_key_pem.")
		return
	}

	if !data.SkipTlsVerify.IsNull() && data.SkipTlsVerify.ValueBool() && !data.CaBundlePem.IsNull() {
		resp.Diagnostics.AddAttributeWarning(path.Root("skip_tls_verify"), "skip_tls_verify is not recommended when ca_bundle_pem is provided.", "")
		return
	}
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &HorizonProvider{
			version: version,
		}
	}
}
