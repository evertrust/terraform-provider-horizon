// Copyright 2022-2026 EVERTRUST
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"

	horizon "github.com/evertrust/horizon-go/v2"
	"github.com/evertrust/horizon-go/v2/models"
	"github.com/evertrust/trustcore/horizonlabel"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

var labelAttrTypes = map[string]attr.Type{
	"label": types.StringType,
	"value": types.StringType,
}

// labelSet returns the labels attribute with one element per label and value.
func labelSet(t *testing.T, pairs ...[2]string) types.Set {
	t.Helper()
	elements := make([]attr.Value, 0, len(pairs))
	for _, p := range pairs {
		elements = append(elements, labelObject(t, types.StringValue(p[0]), types.StringValue(p[1])))
	}
	return types.SetValueMust(types.ObjectType{AttrTypes: labelAttrTypes}, elements)
}

func labelObject(t *testing.T, label, value types.String) types.Object {
	t.Helper()
	return types.ObjectValueMust(labelAttrTypes, map[string]attr.Value{"label": label, "value": value})
}

// labelPairs returns the label elements as label and value pairs.
func labelPairs(elements []models.RequestLabelElement) [][2]string {
	out := make([][2]string, 0, len(elements))
	for _, e := range elements {
		out = append(out, [2]string{e.Label, e.GetValue()})
	}
	return out
}

// errorsOn returns the summaries of the errors on attr.
func errorsOn(diags diag.Diagnostics, attr path.Path) []string {
	var out []string
	for _, d := range diags.Errors() {
		if withPath, ok := d.(diag.DiagnosticWithPath); ok && withPath.Path().Equal(attr) {
			out = append(out, d.Summary())
		}
	}
	return out
}

func TestRequestLabels(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name   string
		labels types.Set
		want   [][2]string
	}{
		{"no label", types.SetNull(types.ObjectType{AttrTypes: labelAttrTypes}), [][2]string{}},
		{"empty set", labelSet(t), [][2]string{}},
		{"one label", labelSet(t, [2]string{"env", "prod"}), [][2]string{{"env", "prod"}}},
		{"value with colons", labelSet(t, [2]string{"url", "https://example.com:8443"}), [][2]string{{"url", "https://example.com:8443"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, diags := requestLabels(ctx, tt.labels)
			if diags.HasError() {
				t.Fatalf("unexpected errors: %v", diags)
			}
			if got == nil {
				t.Fatal("requestLabels returned nil: an update would not clear the labels")
			}
			if pairs := labelPairs(got); !reflect.DeepEqual(pairs, tt.want) {
				t.Errorf("labels = %v, want %v", pairs, tt.want)
			}
		})
	}
}

func TestRequestLabels_KeepsEveryLabel(t *testing.T) {
	got, diags := requestLabels(context.Background(), labelSet(t, [2]string{"env", "prod"}, [2]string{"team", "pki"}))
	if diags.HasError() {
		t.Fatalf("unexpected errors: %v", diags)
	}
	want := map[string]string{"env": "prod", "team": "pki"}
	if len(got) != len(want) {
		t.Fatalf("got %d labels, want %d: %v", len(got), len(want), labelPairs(got))
	}
	for _, e := range got {
		if want[e.Label] != e.GetValue() {
			t.Errorf("label %q = %q, want %q", e.Label, e.GetValue(), want[e.Label])
		}
	}
}

func TestRequestLabels_Invalid(t *testing.T) {
	tests := []struct {
		name        string
		labels      types.Set
		wantSummary string
		wantDetail  string
	}{
		{"empty label", labelSet(t, [2]string{"", "prod"}), "Invalid label", `A label with the value "prod" has an empty name.`},
		{"empty value", labelSet(t, [2]string{"env", ""}), "Invalid label", `The label "env" has an empty value.`},
		{"label given twice", labelSet(t, [2]string{"env", "prod"}, [2]string{"env", "dev"}), "Label given twice", `The label "env" is given 2 times`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, diags := requestLabels(context.Background(), tt.labels)
			if got != nil {
				t.Errorf("labels = %v, want none", labelPairs(got))
			}
			if summaries := errorsOn(diags, path.Root("labels")); !reflect.DeepEqual(summaries, []string{tt.wantSummary}) {
				t.Fatalf("errors on labels = %v, want [%s]: %v", summaries, tt.wantSummary, diags)
			}
			if detail := diags.Errors()[0].Detail(); !strings.Contains(detail, tt.wantDetail) {
				t.Errorf("detail = %q, want it to contain %q", detail, tt.wantDetail)
			}
		})
	}
}

func TestCheckLabels_ReportsEveryInvalidLabel(t *testing.T) {
	diags := checkLabels([]horizonlabel.Label{
		{Key: "", Value: "prod"},
		{Key: "env", Value: ""},
		{Key: "team", Value: "pki"},
		{Key: "team", Value: "iam"},
		{Key: "app", Value: "web"},
	})
	want := []string{"Invalid label", "Invalid label", "Label given twice"}
	if got := errorsOn(diags, path.Root("labels")); !reflect.DeepEqual(got, want) {
		t.Fatalf("errors on labels = %v, want %v", got, want)
	}
}

func TestReadLabels_SkipsUnknown(t *testing.T) {
	objectType := types.ObjectType{AttrTypes: labelAttrTypes}
	set := types.SetValueMust(objectType, []attr.Value{
		labelObject(t, types.StringValue("env"), types.StringValue("prod")),
		labelObject(t, types.StringValue("env"), types.StringUnknown()),
		labelObject(t, types.StringUnknown(), types.StringValue("")),
		types.ObjectUnknown(labelAttrTypes),
	})
	got, diags := readLabels(context.Background(), set)
	if diags.HasError() {
		t.Fatalf("unexpected errors: %v", diags)
	}
	if want := []horizonlabel.Label{{Key: "env", Value: "prod"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("labels = %v, want %v", got, want)
	}

	if got, diags := readLabels(context.Background(), types.SetUnknown(objectType)); got != nil || diags.HasError() {
		t.Errorf("unknown set: labels = %v, diagnostics = %v, want none", got, diags)
	}
}

func TestCertificateResourceValidateConfig_Labels(t *testing.T) {
	ctx := context.Background()
	r := CertificateResource{}

	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	schemaType := schemaResp.Schema.Type().TerraformType(ctx)
	labelsType := schemaType.(tftypes.Object).AttributeTypes["labels"].(tftypes.Set)
	label := func(name, value tftypes.Value) tftypes.Value {
		return tftypes.NewValue(labelsType.ElementType, map[string]tftypes.Value{"label": name, "value": value})
	}
	unknown := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)

	tests := []struct {
		name   string
		labels []tftypes.Value
		want   []string
	}{
		{name: "valid labels", labels: []tftypes.Value{label(str("env"), str("prod")), label(str("team"), str("pki"))}},
		{name: "empty label", labels: []tftypes.Value{label(str(""), str("prod"))}, want: []string{"Invalid label"}},
		{name: "empty value", labels: []tftypes.Value{label(str("env"), str(""))}, want: []string{"Invalid label"}},
		{name: "label given twice", labels: []tftypes.Value{label(str("env"), str("prod")), label(str("env"), str("dev"))}, want: []string{"Label given twice"}},
		{name: "value not known yet", labels: []tftypes.Value{label(str("env"), str("prod")), label(str("env"), unknown)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := map[string]tftypes.Value{
				"profile": str("profile"),
				"labels":  tftypes.NewValue(labelsType, tt.labels),
			}
			req := resource.ValidateConfigRequest{
				Config: tfsdk.Config{Raw: rawConfig(t, schemaType, values), Schema: schemaResp.Schema},
			}
			var resp resource.ValidateConfigResponse
			r.ValidateConfig(ctx, req, &resp)

			if got := errorsOn(resp.Diagnostics, path.Root("labels")); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("errors on labels = %v, want %v: %v", got, tt.want, resp.Diagnostics)
			}
			if got := resp.Diagnostics.ErrorsCount(); got != len(tt.want) {
				t.Errorf("got %d errors, want %d: %v", got, len(tt.want), resp.Diagnostics)
			}
		})
	}
}

// submitPath is the Horizon API path of a request submit.
const submitPath = "/api/v1/requests/submit"

// submittedRequestJSON is a WebRA request of workflow with its certificate, as
// Horizon returns it on submit.
func submittedRequestJSON(workflow string) string {
	return `{"_id":"6512f0c4a1b2c3d4e5f60718","module":"webra","workflow":"` + workflow + `","status":"completed",` +
		`"profile":"profile-1","holderId":"holder-1","template":{},` +
		`"registrationDate":1767225600000,"lastModificationDate":1767225600000,"removeAt":1767225600000,` +
		`"certificate":{"_id":"` + testCertID + `","certificate":"pem","dn":"CN=example.com","escrowed":false,` +
		`"holderId":"holder-1","issuer":"CN=CA","keyType":"rsa-2048","metadata":[],"module":"webra",` +
		`"notAfter":1798761600000,"notBefore":1767225600000,"publicKeyThumbprint":"pk","revoked":false,` +
		`"selfSigned":false,"serial":"01","signingAlgorithm":"SHA256WITHRSA","subjectAlternateNames":[],"thumbprint":"tp"}}`
}

// certificateData returns an empty plan or state of the certificate resource
// with the attributes set.
func certificateData(t *testing.T, r *CertificateResource, attributes map[string]any) (resource.SchemaResponse, tftypes.Value) {
	t.Helper()
	ctx := context.Background()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	state := tfsdk.State{Schema: schemaResp.Schema, Raw: tftypes.NewValue(schemaResp.Schema.Type().TerraformType(ctx), nil)}
	var diags diag.Diagnostics
	for name, value := range attributes {
		diags.Append(state.SetAttribute(ctx, path.Root(name), value)...)
	}
	if diags.HasError() {
		t.Fatalf("building the data: %v", diags)
	}
	return schemaResp, state.Raw
}

// submittedLabels returns the labels of the only request submitted to h, and
// whether the request has a labels field.
func submittedLabels(t *testing.T, h *fakeRevokeHorizon) ([]any, bool) {
	t.Helper()
	calls := h.callsTo(submitPath)
	if len(calls) != 1 {
		t.Fatalf("got %d submit calls, want 1", len(calls))
	}
	template, ok := calls[0].body["template"].(map[string]any)
	if !ok {
		t.Fatalf("submitted request has no template: %v", calls[0].body)
	}
	labels, ok := template["labels"]
	if !ok {
		return nil, false
	}
	list, ok := labels.([]any)
	if !ok {
		t.Fatalf("labels = %v, want a list", labels)
	}
	return list, true
}

// labelValues returns the submitted labels as a map of label to value.
func labelValues(t *testing.T, labels []any) map[string]any {
	t.Helper()
	out := make(map[string]any, len(labels))
	for _, l := range labels {
		element, ok := l.(map[string]any)
		if !ok {
			t.Fatalf("label = %v, want an object", l)
		}
		out[element["label"].(string)] = element["value"]
	}
	return out
}

func runCreate(t *testing.T, h *fakeRevokeHorizon, r *CertificateResource, labels types.Set) resource.CreateResponse {
	t.Helper()
	h.on(submitPath, http.StatusCreated, submittedRequestJSON("enroll"))
	schemaResp, plan := certificateData(t, r, map[string]any{
		"profile": "profile-1",
		"labels":  labels,
	})
	resp := resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: tftypes.NewValue(plan.Type(), nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: tfsdk.Plan{Schema: schemaResp.Schema, Raw: plan}}, &resp)
	return resp
}

func TestCreate_SendsLabels(t *testing.T) {
	h, client := newFakeRevokeHorizon(t)
	r := &CertificateResource{client: client}
	resp := runCreate(t, h, r, labelSet(t, [2]string{"env", "prod"}, [2]string{"team", "pki"}))
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", resp.Diagnostics)
	}
	labels, ok := submittedLabels(t, h)
	if !ok {
		t.Fatal("submitted request has no labels")
	}
	if got, want := labelValues(t, labels), map[string]any{"env": "prod", "team": "pki"}; !reflect.DeepEqual(got, want) {
		t.Errorf("submitted labels = %v, want %v", got, want)
	}
}

func TestCreate_InvalidLabelSubmitsNothing(t *testing.T) {
	h, client := newFakeRevokeHorizon(t)
	r := &CertificateResource{client: client}
	resp := runCreate(t, h, r, labelSet(t, [2]string{"env", ""}))
	if got := errorsOn(resp.Diagnostics, path.Root("labels")); !reflect.DeepEqual(got, []string{"Invalid label"}) {
		t.Fatalf("errors on labels = %v, want [Invalid label]: %v", got, resp.Diagnostics)
	}
	if calls := h.callsTo(submitPath); len(calls) != 0 {
		t.Errorf("got %d submit calls, want none", len(calls))
	}
}

func runUpdate(t *testing.T, h *fakeRevokeHorizon, client *horizon.APIClient, prior, planned types.Set) resource.UpdateResponse {
	t.Helper()
	h.on(submitPath, http.StatusCreated, submittedRequestJSON("update"))
	r := &CertificateResource{client: client}
	common := map[string]any{"id": testCertID, "profile": "profile-1", "renewal_trigger": "1798761600000"}
	withLabels := func(labels types.Set) map[string]any {
		out := map[string]any{"labels": labels}
		for k, v := range common {
			out[k] = v
		}
		return out
	}
	schemaResp, state := certificateData(t, r, withLabels(prior))
	_, plan := certificateData(t, r, withLabels(planned))
	resp := resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: state}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: schemaResp.Schema, Raw: plan},
		State: tfsdk.State{Schema: schemaResp.Schema, Raw: state},
	}, &resp)
	return resp
}

func TestUpdate_SendsLabels(t *testing.T) {
	h, client := newFakeRevokeHorizon(t)
	resp := runUpdate(t, h, client, labelSet(t, [2]string{"env", "dev"}), labelSet(t, [2]string{"env", "prod"}, [2]string{"team", "pki"}))
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", resp.Diagnostics)
	}
	labels, ok := submittedLabels(t, h)
	if !ok {
		t.Fatal("submitted request has no labels")
	}
	if got, want := labelValues(t, labels), map[string]any{"env": "prod", "team": "pki"}; !reflect.DeepEqual(got, want) {
		t.Errorf("submitted labels = %v, want %v", got, want)
	}
}

// Removing every label sends an empty list, so that Horizon removes the labels
// of the certificate.
func TestUpdate_RemovedLabelsSendAnEmptyList(t *testing.T) {
	h, client := newFakeRevokeHorizon(t)
	resp := runUpdate(t, h, client, labelSet(t, [2]string{"env", "prod"}), types.SetNull(types.ObjectType{AttrTypes: labelAttrTypes}))
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", resp.Diagnostics)
	}
	labels, ok := submittedLabels(t, h)
	if !ok || len(labels) != 0 {
		t.Errorf("submitted labels = %v (present: %v), want an empty list", labels, ok)
	}
}

func TestUpdate_LabelGivenTwiceSubmitsNothing(t *testing.T) {
	h, client := newFakeRevokeHorizon(t)
	resp := runUpdate(t, h, client, labelSet(t), labelSet(t, [2]string{"env", "prod"}, [2]string{"env", "dev"}))
	if got := errorsOn(resp.Diagnostics, path.Root("labels")); !reflect.DeepEqual(got, []string{"Label given twice"}) {
		t.Fatalf("errors on labels = %v, want [Label given twice]: %v", got, resp.Diagnostics)
	}
	if calls := h.callsTo(submitPath); len(calls) != 0 {
		t.Errorf("got %d submit calls, want none", len(calls))
	}
}
