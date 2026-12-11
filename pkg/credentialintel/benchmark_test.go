package credentialintel_test

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/trufflesecurity/trufflehog/v3/pkg/credentialintel"
)

type benchmarkSource struct{}

func (benchmarkSource) Lookup(context.Context, credentialintel.Credential) (credentialintel.Report, error) {
	return credentialintel.Report{
		Disposition:    credentialintel.DispositionLeak,
		Classification: credentialintel.VerdictHistoricalLeak,
		Record:         credentialintel.Record{EvidenceID: "benchmark-evidence"},
	}, nil
}

type latencySource struct {
	delay time.Duration
}

func (s latencySource) Lookup(context.Context, credentialintel.Credential) (credentialintel.Report, error) {
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	return credentialintel.Report{Classification: credentialintel.VerdictHistoricalLeak}, nil
}

var benchmarkSink credentialintel.Comparison
var benchmarkReportSink credentialintel.Report

func BenchmarkDirectSource(b *testing.B) {
	source := benchmarkSource{}
	credential := credentialintel.Credential{Detector: "benchmark", Secret: "fixed-benchmark-credential"}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		report, _ := source.Lookup(ctx, credential)
		benchmarkReportSink = report
	}
	runtime.KeepAlive(benchmarkReportSink)
}

func BenchmarkComparator_CacheHit(b *testing.B) {
	comparator, err := credentialintel.New(benchmarkSource{}, credentialintel.WithCacheCapacity(1024))
	if err != nil {
		b.Fatal(err)
	}
	credential := credentialintel.Credential{Detector: "benchmark", Secret: "fixed-benchmark-credential"}
	ctx := context.Background()
	comparator.Compare(ctx, credential)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchmarkSink = comparator.Compare(ctx, credential)
	}
	runtime.KeepAlive(benchmarkSink)
}

func BenchmarkComparator_CacheMissUnique(b *testing.B) {
	comparator, err := credentialintel.New(benchmarkSource{}, credentialintel.WithCacheCapacity(4096))
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		credential := credentialintel.Credential{
			Detector: "benchmark",
			Secret:   fmt.Sprintf("unique-benchmark-credential-%08d", i),
		}
		benchmarkSink = comparator.Compare(ctx, credential)
	}
	runtime.KeepAlive(benchmarkSink)
}

func BenchmarkComparator_ParallelCacheHit(b *testing.B) {
	comparator, err := credentialintel.New(benchmarkSource{}, credentialintel.WithCacheCapacity(1024))
	if err != nil {
		b.Fatal(err)
	}
	credential := credentialintel.Credential{Detector: "benchmark", Secret: "parallel-cache-credential"}
	ctx := context.Background()
	comparator.Compare(ctx, credential)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = comparator.Compare(ctx, credential)
		}
	})
}

// BenchmarkEndToEndDirectLatency models an intelligence API call dominated by
// network latency. The comparator cold path adds only local bookkeeping.
func BenchmarkEndToEndDirectLatency(b *testing.B) {
	source := latencySource{delay: 50 * time.Microsecond}
	credential := credentialintel.Credential{Detector: "benchmark", Secret: "latency-credential"}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		report, _ := source.Lookup(ctx, credential)
		benchmarkReportSink = report
	}
	runtime.KeepAlive(benchmarkReportSink)
}

func BenchmarkEndToEndComparatorColdLatency(b *testing.B) {
	comparator, err := credentialintel.New(latencySource{delay: 50 * time.Microsecond}, credentialintel.WithCacheCapacity(4096))
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		credential := credentialintel.Credential{Detector: "benchmark", Secret: fmt.Sprintf("latency-credential-%08d", i)}
		benchmarkSink = comparator.Compare(ctx, credential)
	}
	runtime.KeepAlive(benchmarkSink)
}
