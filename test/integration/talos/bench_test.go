//go:build integration

package talos

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseSizeMiB(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		want   float64
		wantOK bool
	}{
		{name: "docker binary MiB", in: "607.9MiB", want: 607.9, wantOK: true},
		{name: "docker binary GiB", in: "1.5GiB", want: 1536, wantOK: true},
		{name: "podman decimal MB", in: "1048.576MB", want: 1000, wantOK: true},
		{name: "decimal kB with spaces", in: " 512kB ", want: 0.48828125, wantOK: true},
		{name: "zero bytes", in: "0B", want: 0, wantOK: true},
		{name: "empty", in: "", wantOK: false},
		{name: "unknown unit", in: "12parsecs", wantOK: false},
		{name: "no number", in: "MiB", wantOK: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseSizeMiB(tc.in)
			if ok != tc.wantOK {
				t.Fatalf("parseSizeMiB(%q) ok = %v, want %v", tc.in, ok, tc.wantOK)
			}
			if ok && math.Abs(got-tc.want) > 1e-6 {
				t.Fatalf("parseSizeMiB(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestRecordMemSamplePeaks(t *testing.T) {
	tests := []struct {
		name          string
		samples       []string
		wantTotal     float64
		wantNode      map[string]float64
		wantSampleCnt int
	}{
		{
			name: "peaks tracked per node and for the summed sample",
			samples: []string{
				"c-cp\t100MiB / 62GiB\nc-w\t50MiB / 62GiB",
				"c-cp\t300MiB / 62GiB\nc-w\t20MiB / 62GiB",
				"c-cp\t200MiB / 62GiB\nc-w\t90MiB / 62GiB",
			},
			wantTotal:     320,
			wantNode:      map[string]float64{"cp": 300, "w": 90},
			wantSampleCnt: 3,
		},
		{
			name:          "foreign containers and garbage lines ignored",
			samples:       []string{"other\t999MiB / 1GiB\ngarbage\nc-cp\tn/a / 1GiB"},
			wantTotal:     0,
			wantNode:      map[string]float64{},
			wantSampleCnt: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := &Env{bench: &benchSampler{peakNode: map[string]float64{}, phases: map[string]float64{}}}
			for _, s := range tc.samples {
				e.recordMemSample(s, map[string]string{"c-cp": "cp", "c-w": "w"})
			}
			if e.bench.peakTotal != tc.wantTotal || e.bench.samples != tc.wantSampleCnt {
				t.Fatalf("peakTotal=%v samples=%d, want %v/%d", e.bench.peakTotal, e.bench.samples, tc.wantTotal, tc.wantSampleCnt)
			}
			if len(e.bench.peakNode) != len(tc.wantNode) {
				t.Fatalf("peakNode = %v, want %v", e.bench.peakNode, tc.wantNode)
			}
			for k, v := range tc.wantNode {
				if e.bench.peakNode[k] != v {
					t.Fatalf("peakNode[%s] = %v, want %v", k, e.bench.peakNode[k], v)
				}
			}
		})
	}
}

func TestFinishBenchSkipsSkippedTests(t *testing.T) {
	tests := []struct {
		name         string
		skip         bool
		wantRecorded bool
		wantPassed   bool
	}{
		{
			name:         "skipped test emits no benchmark result",
			skip:         true,
			wantRecorded: false,
		},
		{
			name:         "passing test emits benchmark result with passed true",
			skip:         false,
			wantRecorded: true,
			wantPassed:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			benchFile := filepath.Join(t.TempDir(), "bench.jsonl")
			t.Setenv("SIGILS_IT_BENCH_FILE", benchFile)

			t.Run("target", func(sub *testing.T) {
				env := &Env{
					T:       sub,
					RT:      &ContainerRuntime{Bin: "stub"},
					Mode:    NetworkModePortmap,
					Started: time.Now(),
				}
				env.startBench()
				sub.Cleanup(func() {
					env.finishBench(context.Background())
				})
				if tc.skip {
					sub.Skip("portmap upgrade unsupported")
				}
			})

			data, err := os.ReadFile(benchFile)
			if !tc.wantRecorded {
				if err == nil && strings.TrimSpace(string(data)) != "" {
					t.Fatalf("skipped test unexpectedly recorded benchmark line: %s", string(data))
				}
				return
			}
			if err != nil {
				t.Fatalf("expected benchmark file to be written: %v", err)
			}
			var got BenchResult
			if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &got); err != nil {
				t.Fatalf("unmarshal BenchResult: %v (%s)", err, string(data))
			}
			if got.Passed != tc.wantPassed {
				t.Fatalf("BenchResult.Passed = %v, want %v", got.Passed, tc.wantPassed)
			}
		})
	}
}

func TestBenchFileWriteFailuresAreReported(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "does-not-exist", "bench.jsonl")
	if err := checkBenchFileWritable(missingDir); err == nil {
		t.Fatalf("checkBenchFileWritable(%s) succeeded, want error for nonexistent directory", missingDir)
	}
	if err := appendBenchLine(missingDir, []byte(`{"test":"x"}`)); err == nil {
		t.Fatalf("appendBenchLine(%s) succeeded, want error for nonexistent directory", missingDir)
	}

	ok := filepath.Join(t.TempDir(), "bench.jsonl")
	if err := checkBenchFileWritable(ok); err != nil {
		t.Fatalf("checkBenchFileWritable: %v", err)
	}
	if err := appendBenchLine(ok, []byte(`{"test":"a"}`)); err != nil {
		t.Fatalf("appendBenchLine a: %v", err)
	}
	if err := appendBenchLine(ok, []byte(`{"test":"b"}`)); err != nil {
		t.Fatalf("appendBenchLine b: %v", err)
	}
	data, err := os.ReadFile(ok)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	// The preflight must not leave blank lines in the JSONL results.
	if got, want := string(data), "{\"test\":\"a\"}\n{\"test\":\"b\"}\n"; got != want {
		t.Fatalf("bench file = %q, want %q", got, want)
	}
}

func TestRecordBenchResultReportsFailedWrite(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("/dev/full unavailable")
	}
	res := &BenchResult{Test: "t", Passed: true}
	raw, writeErr, err := recordBenchResult(res, "/dev/full")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if writeErr == nil {
		t.Fatal("writing to /dev/full succeeded, want ENOSPC")
	}
	var got BenchResult
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal logged result: %v (%s)", err, raw)
	}
	if got.Passed || got.WriteError == "" {
		t.Fatalf("logged result after failed write = passed:%v write_error:%q, want passed:false with write_error", got.Passed, got.WriteError)
	}

	ok := filepath.Join(t.TempDir(), "bench.jsonl")
	res = &BenchResult{Test: "t", Passed: true}
	raw, writeErr, err = recordBenchResult(res, ok)
	if err != nil || writeErr != nil {
		t.Fatalf("recordBenchResult: err=%v writeErr=%v", err, writeErr)
	}
	got = BenchResult{}
	if err := json.Unmarshal(raw, &got); err != nil || !got.Passed || got.WriteError != "" {
		t.Fatalf("logged result after successful write = %s (err=%v), want passed:true without write_error", raw, err)
	}
}
