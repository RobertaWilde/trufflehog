package credentialintel

import (
	"context"
	"maps"
	"strconv"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
)

// ExtraData keys used when attaching a comparison to a detector result.
const (
	ExtraDataVerdict    = "credential_intel_verdict"
	ExtraDataCode       = "credential_intel_code"
	ExtraDataUsed       = "credential_intel_used"
	ExtraDataCached     = "credential_intel_cached"
	ExtraDataEvidenceID = "credential_intel_evidence_id"
	ExtraDataBreach     = "credential_intel_breach"
)

// CredentialFromResult maps a TruffleHog detector result to the scanner-neutral
// credential used by the comparison component. RawV2 is preferred because it
// preserves combined ID/secret material for multi-part credentials.
func CredentialFromResult(result detectors.Result) Credential {
	detectorName := result.DetectorName
	if detectorName == "" {
		detectorName = result.DetectorType.String()
	}

	credential := Credential{Detector: detectorName}
	if len(result.SecretParts) > 0 {
		credential.Parts = maps.Clone(result.SecretParts)
	}
	switch {
	case len(result.RawV2) > 0:
		credential.Secret = string(result.RawV2)
	case len(result.Raw) > 0:
		credential.Secret = string(result.Raw)
	}
	return credential
}

// CompareDetectorResult compares one detector result with a shared Comparator.
func CompareDetectorResult(ctx context.Context, comparator *Comparator, result detectors.Result) Comparison {
	return comparator.Compare(ctx, CredentialFromResult(result))
}

// CompareDetectorResults compares a batch sequentially. Scanner workers should
// call CompareDetectorResult concurrently when the surrounding pipeline already
// has a worker pool; Comparator itself is safe for concurrent use.
func CompareDetectorResults(ctx context.Context, comparator *Comparator, results []detectors.Result) []Comparison {
	comparisons := make([]Comparison, len(results))
	for index := range results {
		comparisons[index] = CompareDetectorResult(ctx, comparator, results[index])
	}
	return comparisons
}

// AttachComparison writes the non-secret comparison conclusion into the
// detector result's ExtraData map so existing JSON/plain output can surface it.
// Existing ExtraData entries are preserved.
func AttachComparison(result *detectors.Result, comparison Comparison) {
	if result == nil {
		return
	}
	if result.ExtraData == nil {
		result.ExtraData = make(map[string]string)
	}

	result.ExtraData[ExtraDataVerdict] = string(comparison.Verdict)
	result.ExtraData[ExtraDataCode] = string(comparison.Code)
	result.ExtraData[ExtraDataUsed] = strconv.FormatBool(comparison.AlreadyUsed())
	result.ExtraData[ExtraDataCached] = strconv.FormatBool(comparison.Cached)
	if comparison.Record.EvidenceID != "" {
		result.ExtraData[ExtraDataEvidenceID] = comparison.Record.EvidenceID
	}
	if comparison.Record.Breach != "" {
		result.ExtraData[ExtraDataBreach] = comparison.Record.Breach
	}
}

// CompareAndAttachDetectorResult compares a pointer result and attaches the
// conclusion to its ExtraData. It is the shortest integration point for a
// scanning worker that owns one result.
func CompareAndAttachDetectorResult(ctx context.Context, comparator *Comparator, result *detectors.Result) Comparison {
	if result == nil {
		return comparator.Compare(ctx, Credential{})
	}
	comparison := CompareDetectorResult(ctx, comparator, *result)
	AttachComparison(result, comparison)
	return comparison
}
