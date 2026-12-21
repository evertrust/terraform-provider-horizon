// Copyright 2022-2026 EVERTRUST
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/evertrust/horizon-go/v2/models"
	"github.com/evertrust/trustcore/horizonlabel"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// requestLabels returns the labels to send to Horizon on enroll and update,
// built by horizonlabel from the labels attribute.
//
// With no label it returns an empty slice, never nil: the request then holds
// "labels": [], so that an update removes the labels of the certificate. A nil
// slice would leave the labels out of the request.
func requestLabels(ctx context.Context, labels types.Set) ([]models.RequestLabelElement, diag.Diagnostics) {
	userLabels, diags := readLabels(ctx, labels)
	diags.Append(checkLabels(userLabels)...)
	if diags.HasError() {
		return nil, diags
	}
	elements, err := horizonlabel.Elements(userLabels)
	if err != nil {
		diags.AddAttributeError(path.Root("labels"), "Invalid labels", err.Error())
		return nil, diags
	}
	if elements == nil {
		elements = []models.RequestLabelElement{}
	}
	return elements, diags
}

// readLabels reads the labels attribute. A label whose name or value is not
// known yet, at plan, is left out: it is checked at apply, once known.
func readLabels(ctx context.Context, labels types.Set) ([]horizonlabel.Label, diag.Diagnostics) {
	var diags diag.Diagnostics
	if labels.IsNull() || labels.IsUnknown() {
		return nil, diags
	}
	out := make([]horizonlabel.Label, 0, len(labels.Elements()))
	for _, element := range labels.Elements() {
		object, ok := element.(types.Object)
		if !ok || object.IsNull() || object.IsUnknown() {
			continue
		}
		var label certificateLabelModel
		diags.Append(object.As(ctx, &label, basetypes.ObjectAsOptions{})...)
		if diags.HasError() {
			return nil, diags
		}
		if label.Label.IsUnknown() || label.Value.IsUnknown() {
			continue
		}
		out = append(out, horizonlabel.Label{Key: label.Label.ValueString(), Value: label.Value.ValueString()})
	}
	return out, diags
}

// checkLabels returns an error on labels for each label horizonlabel refuses
// (empty name or value) and for each label given twice.
//
// labels is a set, so the same label can be given twice with two values.
// horizonlabel keeps the last one, but a set has no meaningful order: the
// provider refuses the label instead of picking a value for the user.
func checkLabels(labels []horizonlabel.Label) diag.Diagnostics {
	var diags diag.Diagnostics
	count := make(map[string]int, len(labels))
	for _, label := range labels {
		// Each label is checked on its own, so that every invalid label is
		// reported, not only the first one.
		if _, err := horizonlabel.Elements([]horizonlabel.Label{label}); err != nil {
			diags.Append(invalidLabel(label, err))
			continue
		}
		count[label.Key]++
	}
	duplicates := make([]string, 0)
	for key, n := range count {
		if n > 1 {
			duplicates = append(duplicates, key)
		}
	}
	slices.Sort(duplicates)
	for _, key := range duplicates {
		diags.AddAttributeError(
			path.Root("labels"),
			"Label given twice",
			fmt.Sprintf("The label %q is given %d times, with different values. Horizon keeps one value per label: give this label once.", key, count[key]),
		)
	}
	return diags
}

// invalidLabel is the error on labels for a label horizonlabel refuses.
func invalidLabel(label horizonlabel.Label, err error) diag.Diagnostic {
	detail := err.Error()
	switch {
	case errors.Is(err, horizonlabel.ErrEmptyKey):
		detail = fmt.Sprintf("A label with the value %q has an empty name. Give it the name of a Horizon label.", label.Value)
	case errors.Is(err, horizonlabel.ErrEmptyValue):
		detail = fmt.Sprintf("The label %q has an empty value. Give it a value, or remove the label.", label.Key)
	}
	return diag.NewAttributeErrorDiagnostic(path.Root("labels"), "Invalid label", detail)
}
