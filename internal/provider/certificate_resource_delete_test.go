// Copyright 2022-2026 EVERTRUST
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	horizon "github.com/evertrust/horizon-go/v2"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// Paths of the Horizon API called by Delete.
const (
	revokeSubmitPath = "/api/v1/requests/submit"
	certFindPath     = "/api/v1/certificates/find"
)

// revokeRequestJSON is a WebRA revoke request with status, as Horizon returns
// it on submit.
func revokeRequestJSON(status string) string {
	return `{"_id":"6512f0c4a1b2c3d4e5f60718","module":"webra","workflow":"revoke","status":"` + status + `",` +
		`"profile":"profile-1","holderId":"holder-1","template":{},` +
		`"registrationDate":1767225600000,"lastModificationDate":1767225600000,"removeAt":1767225600000}`
}

// foundCertificateJSON is a certificate as CertificateFind returns it.
func foundCertificateJSON(revoked bool) string {
	state := "false"
	if revoked {
		state = "true"
	}
	return `{"certificate":{"_id":"` + testCertID + `","certificate":"pem","dn":"CN=example.com","escrowed":false,` +
		`"holderId":"holder-1","issuer":"CN=CA","keyType":"rsa-2048","metadata":[],"module":"webra",` +
		`"notAfter":1798761600000,"notBefore":1767225600000,"publicKeyThumbprint":"pk","revoked":` + state + `,` +
		`"selfSigned":false,"serial":"01","signingAlgorithm":"SHA256WITHRSA","subjectAlternateNames":[],"thumbprint":"tp"},` +
		`"permissions":{"migrate":false,"requestMigrate":false,"requestRevoke":true,"requestUpdate":false,"revoke":true,"update":false}}`
}

const revokeRefusedJSON = `{"error":"RQ-004","status":400,"title":"Revocation refused","message":"Revocation refused","detail":"certificate cannot be revoked"}`

// recordedCall is a call received by the fake Horizon.
type recordedCall struct {
	path string
	body map[string]any
}

// fakeRevokeHorizon answers each path with a fixed status and body, and
// records the calls.
type fakeRevokeHorizon struct {
	t      *testing.T
	mu     sync.Mutex
	routes map[string]struct {
		status int
		body   string
	}
	calls []recordedCall
}

func newFakeRevokeHorizon(t *testing.T) (*fakeRevokeHorizon, *horizon.APIClient) {
	t.Helper()
	h := &fakeRevokeHorizon{t: t, routes: map[string]struct {
		status int
		body   string
	}{}}
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	cfg := horizon.NewConfiguration()
	cfg.Servers = horizon.ServerConfigurations{{URL: server.URL}}
	cfg.Scheme = "http"
	return h, horizon.NewAPIClient(cfg)
}

func (h *fakeRevokeHorizon) on(path string, status int, body string) {
	h.routes[path] = struct {
		status int
		body   string
	}{status, body}
}

func (h *fakeRevokeHorizon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	var body map[string]any
	if len(data) > 0 {
		if err := json.Unmarshal(data, &body); err != nil {
			h.t.Errorf("%s %s: body is not JSON: %v", r.Method, r.URL.Path, err)
		}
	}
	h.mu.Lock()
	h.calls = append(h.calls, recordedCall{path: r.URL.Path, body: body})
	h.mu.Unlock()

	route, ok := h.routes[r.URL.Path]
	if r.Method != http.MethodPost || !ok {
		h.t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(route.status)
	_, _ = w.Write([]byte(route.body))
}

func (h *fakeRevokeHorizon) callsTo(path string) []recordedCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []recordedCall
	for _, c := range h.calls {
		if c.path == path {
			out = append(out, c)
		}
	}
	return out
}

// deleteState is the prior state of a certificate resource with only its ID
// and revoke_on_delete set.
func deleteState(t *testing.T, r *CertificateResource, revokeOnDelete bool) tfsdk.State {
	t.Helper()
	ctx := context.Background()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("schema: %v", schemaResp.Diagnostics)
	}

	state := tfsdk.State{
		Schema: schemaResp.Schema,
		Raw:    tftypes.NewValue(schemaResp.Schema.Type().TerraformType(ctx), nil),
	}
	var diags diag.Diagnostics
	diags.Append(state.SetAttribute(ctx, path.Root("id"), testCertID)...)
	diags.Append(state.SetAttribute(ctx, path.Root("revoke_on_delete"), revokeOnDelete)...)
	if diags.HasError() {
		t.Fatalf("building the state: %v", diags)
	}
	return state
}

func runDelete(t *testing.T, client *horizon.APIClient, revokeOnDelete bool) diag.Diagnostics {
	t.Helper()
	r := &CertificateResource{client: client}
	state := deleteState(t, r, revokeOnDelete)
	resp := resource.DeleteResponse{State: state}
	r.Delete(context.Background(), resource.DeleteRequest{State: state}, &resp)
	return resp.Diagnostics
}

func TestDelete_RevokesValidCertificate(t *testing.T) {
	h, client := newFakeRevokeHorizon(t)
	h.on(revokeSubmitPath, http.StatusCreated, revokeRequestJSON("completed"))

	diags := runDelete(t, client, true)

	if len(diags) != 0 {
		t.Fatalf("diagnostics = %v, want none", diags)
	}
	submits := h.callsTo(revokeSubmitPath)
	if len(submits) != 1 {
		t.Fatalf("submit calls = %d, want 1", len(submits))
	}
	body := submits[0].body
	if body["workflow"] != "revoke" || body["certificateId"] != testCertID {
		t.Errorf("submitted workflow = %v, certificateId = %v, want revoke and %s", body["workflow"], body["certificateId"], testCertID)
	}
	template, _ := body["template"].(map[string]any)
	if template["revocationReason"] != "cessationofoperation" {
		t.Errorf("submitted revocationReason = %v, want cessationofoperation", template["revocationReason"])
	}
	if finds := h.callsTo(certFindPath); len(finds) != 0 {
		t.Errorf("find calls = %d, want 0 when the revoke is accepted", len(finds))
	}
}

func TestDelete_AlreadyRevokedCertificateIsAWarning(t *testing.T) {
	h, client := newFakeRevokeHorizon(t)
	h.on(revokeSubmitPath, http.StatusBadRequest, revokeRefusedJSON)
	h.on(certFindPath, http.StatusOK, foundCertificateJSON(true))

	diags := runDelete(t, client, true)

	if diags.HasError() {
		t.Fatalf("diagnostics have an error: %v", diags)
	}
	warnings := diags.Warnings()
	if len(warnings) != 1 {
		t.Fatalf("warnings = %v, want 1", warnings)
	}
	if warnings[0].Summary() != "Certificate already revoked" || !strings.Contains(warnings[0].Detail(), testCertID) {
		t.Errorf("warning = %q: %q, want the already revoked warning naming %s", warnings[0].Summary(), warnings[0].Detail(), testCertID)
	}
	finds := h.callsTo(certFindPath)
	if len(finds) != 1 || finds[0].body["id"] != testCertID {
		t.Errorf("find calls = %v, want one lookup of %s", finds, testCertID)
	}
}

func TestDelete_RefusedRevokeIsAnError(t *testing.T) {
	h, client := newFakeRevokeHorizon(t)
	h.on(revokeSubmitPath, http.StatusBadRequest, revokeRefusedJSON)
	h.on(certFindPath, http.StatusOK, foundCertificateJSON(false))

	diags := runDelete(t, client, true)

	errs := diags.Errors()
	if len(errs) != 1 {
		t.Fatalf("errors = %v, want 1", errs)
	}
	if errs[0].Summary() != "Failed to revoke certificate" {
		t.Errorf("error summary = %q, want %q", errs[0].Summary(), "Failed to revoke certificate")
	}
	// The detail is the Horizon problem read by horizonerror.
	for _, want := range []string{"RQ-004", "Revocation refused", "certificate cannot be revoked"} {
		if !strings.Contains(errs[0].Detail(), want) {
			t.Errorf("error detail = %q, want it to contain %q", errs[0].Detail(), want)
		}
	}
}

func TestDelete_WithoutRevokeOnDeleteCallsNothing(t *testing.T) {
	h, client := newFakeRevokeHorizon(t)

	diags := runDelete(t, client, false)

	if len(diags) != 0 {
		t.Fatalf("diagnostics = %v, want none", diags)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.calls) != 0 {
		t.Errorf("Horizon calls = %v, want none", h.calls)
	}
}

func TestDelete_RefusedRevokeTellsWhyTheCheckFailed(t *testing.T) {
	h, client := newFakeRevokeHorizon(t)
	h.on(revokeSubmitPath, http.StatusBadRequest, revokeRefusedJSON)
	h.on(certFindPath, http.StatusForbidden, `{"error":"SEC-PERM-001","status":403,"title":"Insufficient privileges","message":"Insufficient privileges"}`)

	diags := runDelete(t, client, true)

	errs := diags.Errors()
	if len(errs) != 1 {
		t.Fatalf("errors = %v, want 1", errs)
	}
	// The Horizon problem of the revoke request, then why the already
	// revoked check failed.
	for _, want := range []string{"RQ-004", "could not check whether the certificate is already revoked", "SEC-PERM-001"} {
		if !strings.Contains(errs[0].Detail(), want) {
			t.Errorf("error detail = %q, want it to contain %q", errs[0].Detail(), want)
		}
	}
}

// The provider leaves the client unset when its block has unknown values: a
// revoke then fails with an error instead of a panic, and a delete without
// revoke still succeeds.
func TestDelete_WithoutClient(t *testing.T) {
	if diags := runDelete(t, nil, true); !containsErrorSummary(diags, "Provider not configured") {
		t.Errorf("revoke_on_delete true: diagnostics = %v, want the provider not configured error", diags)
	}
	if diags := runDelete(t, nil, false); len(diags) != 0 {
		t.Errorf("revoke_on_delete false: diagnostics = %v, want none", diags)
	}
}
