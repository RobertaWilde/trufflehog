package credentialintel_test

import (
	"context"
	"fmt"

	"github.com/trufflesecurity/trufflehog/v3/pkg/credentialintel"
)

func ExampleComparator_Compare() {
	source := credentialintel.SourceFunc(func(context.Context, credentialintel.Credential) (credentialintel.Report, error) {
		return credentialintel.Report{
			Disposition:    credentialintel.DispositionLeak,
			Classification: credentialintel.VerdictHistoricalLeak,
			Record: credentialintel.Record{
				EvidenceID: "breach-example",
				Used:       true,
				UsageCount: 3,
			},
		}, nil
	})

	comparator, err := credentialintel.New(source, credentialintel.WithCacheCapacity(10_000))
	if err != nil {
		panic(err)
	}

	result := comparator.Compare(context.Background(), credentialintel.Credential{
		Detector: "github",
		Secret:   "example-token",
	})

	fmt.Printf("%s used=%t cached=%t\n", result.Verdict, result.AlreadyUsed(), result.Cached)
	// Output: historical_leak used=true cached=false
}
