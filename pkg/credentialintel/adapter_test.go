package credentialintel_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/credentialintel"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
)

func TestCredentialFromDetectorResult_PrefersRawV2AndClonesParts(t *testing.T) {
	parts := map[string]string{
		"access_key_id": "AKIAEXAMPLE",
		"secret":        "aws-secret-value",
	}
	result := detectors.Result{
		DetectorType: detector_typepb.DetectorType_CustomRegex,
		DetectorName: "custom-aws-like",
		Raw:          []byte("raw-primary-secret"),
		RawV2:        []byte("AKIAEXAMPLE=aws-secret-value"),
		SecretParts:  parts,
		Redacted:     "AKIA****",
	}

	credential := credentialintel.CredentialFromResult(result)
	assert.Equal(t, "custom-aws-like", credential.Detector)
	assert.Equal(t, "AKIAEXAMPLE=aws-secret-value", credential.Secret)
	assert.Equal(t, parts, credential.Parts)

	parts["access_key_id"] = "mutated-after-conversion"
	assert.Equal(t, "AKIAEXAMPLE", credential.Parts["access_key_id"])
}

func TestCredentialFromDetectorResult_FallsBackToRawAndTypeName(t *testing.T) {
	result := detectors.Result{
		DetectorType: detector_typepb.DetectorType_AWS,
		Raw:          []byte("only-raw-secret"),
	}
	credential := credentialintel.CredentialFromResult(result)
	assert.Equal(t, result.DetectorType.String(), credential.Detector)
	assert.Equal(t, "only-raw-secret", credential.Secret)
	assert.Nil(t, credential.Parts)
}

func TestCompareDetectorResult_UsesSharedComparator(t *testing.T) {
	source := &fakeSource{report: credentialintel.Report{
		Classification: credentialintel.VerdictHistoricalLeak,
		Record:         credentialintel.Record{Used: true, UsageCount: 2},
	}}
	comparator, err := credentialintel.New(source)
	require.NoError(t, err)

	result := detectors.Result{
		DetectorType: detector_typepb.DetectorType_AWS,
		Raw:          []byte("adapter-secret"),
	}
	comparison := credentialintel.CompareDetectorResult(context.Background(), comparator, result)
	assert.Equal(t, credentialintel.VerdictHistoricalLeak, comparison.Verdict)
	assert.True(t, comparison.AlreadyUsed())
	assert.Equal(t, 1, source.CallCount())
}

func TestAttachComparison_PreservesExistingExtraData(t *testing.T) {
	result := &detectors.Result{
		ExtraData: map[string]string{"detector_note": "keep-me"},
	}
	comparison := credentialintel.Comparison{
		Verdict: credentialintel.VerdictHistoricalLeak,
		Code:    credentialintel.CodeHistoricalLeak,
		Cached:  true,
		Record: credentialintel.Record{
			Used:       true,
			EvidenceID: "evidence-42",
			Breach:     "example-breach",
		},
	}

	credentialintel.AttachComparison(result, comparison)

	assert.Equal(t, "keep-me", result.ExtraData["detector_note"])
	assert.Equal(t, "historical_leak", result.ExtraData[credentialintel.ExtraDataVerdict])
	assert.Equal(t, "historical_leak", result.ExtraData[credentialintel.ExtraDataCode])
	assert.Equal(t, "true", result.ExtraData[credentialintel.ExtraDataUsed])
	assert.Equal(t, "true", result.ExtraData[credentialintel.ExtraDataCached])
	assert.Equal(t, "evidence-42", result.ExtraData[credentialintel.ExtraDataEvidenceID])
	assert.Equal(t, "example-breach", result.ExtraData[credentialintel.ExtraDataBreach])
}

func TestCompareAndAttachDetectorResult_InitializesExtraData(t *testing.T) {
	source := &fakeSource{report: credentialintel.Report{
		Classification: credentialintel.VerdictNewLeak,
		Record:         credentialintel.Record{EvidenceID: "new-evidence"},
	}}
	comparator, err := credentialintel.New(source)
	require.NoError(t, err)
	result := &detectors.Result{Raw: []byte("attach-secret")}

	comparison := credentialintel.CompareAndAttachDetectorResult(context.Background(), comparator, result)

	assert.Equal(t, credentialintel.VerdictNewLeak, comparison.Verdict)
	require.NotNil(t, result.ExtraData)
	assert.Equal(t, "new_leak", result.ExtraData[credentialintel.ExtraDataVerdict])
	assert.Equal(t, "new-evidence", result.ExtraData[credentialintel.ExtraDataEvidenceID])
}

func TestAttachComparison_NilResultDoesNotPanic(t *testing.T) {
	assert.NotPanics(t, func() {
		credentialintel.AttachComparison(nil, credentialintel.Comparison{Verdict: credentialintel.VerdictIntelMissing})
	})
}
