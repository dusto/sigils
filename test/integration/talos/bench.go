//go:build integration

package talos

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// benchSampleInterval is how often the background sampler polls `<cli> stats` for peak memory.
const benchSampleInterval = 5 * time.Second

// BenchResult is the per-run resource summary logged as `SIGILS_IT_BENCH {json}` and, when
// SIGILS_IT_BENCH_FILE is set, appended to that file as one JSON line (Slice 4 local benchmarking).
type BenchResult struct {
	Test           string             `json:"test"`
	Passed         bool               `json:"passed"`
	HostOS         string             `json:"host_os"`
	HostArch       string             `json:"host_arch"`
	WSL            bool               `json:"wsl,omitempty"`
	Runtime        string             `json:"runtime"`
	RuntimeVersion string             `json:"runtime_version,omitempty"`
	Rootless       bool               `json:"rootless"`
	DesktopVM      bool               `json:"desktop_vm,omitempty"`
	NetworkMode    string             `json:"network_mode"`
	Store          string             `json:"store"`
	Image          string             `json:"image"`
	ControlPlanes  int                `json:"control_planes"`
	Workers        int                `json:"workers"`
	WallSeconds    float64            `json:"wall_seconds"`
	Samples        int                `json:"samples"`
	PeakTotalMiB   float64            `json:"peak_total_mib"`
	PeakNodeMiB    map[string]float64 `json:"peak_node_mib"`
	DiskMiB        float64            `json:"disk_mib,omitempty"`
	DiskNote       string             `json:"disk_note,omitempty"`
	Phases         map[string]float64 `json:"phases_seconds,omitempty"`
	// WriteError records a failure to append this result to SIGILS_IT_BENCH_FILE; the run then
	// fails, so Passed is false on the logged result.
	WriteError string `json:"write_error,omitempty"`
}

type benchSampler struct {
	mu        sync.Mutex
	peakNode  map[string]float64
	peakTotal float64
	samples   int
	phases    map[string]float64
	stop      context.CancelFunc
	done      chan struct{}
}

func (e *Env) startBench() {
	if path := benchFilePath(); path != "" {
		if err := checkBenchFileWritable(path); err != nil {
			e.T.Fatalf("bench: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &benchSampler{peakNode: map[string]float64{}, phases: map[string]float64{}, stop: cancel, done: make(chan struct{})}
	e.bench = b
	go func() {
		defer close(b.done)
		ticker := time.NewTicker(benchSampleInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				e.sampleMemory(ctx)
			}
		}
	}()
}

// markPhase records the elapsed wall-clock time at a named phase (fed by LogStats).
func (e *Env) markPhase(phase string) {
	if e.bench == nil {
		return
	}
	e.bench.mu.Lock()
	defer e.bench.mu.Unlock()
	if _, seen := e.bench.phases[phase]; !seen {
		e.bench.phases[phase] = time.Since(e.Started).Round(time.Second).Seconds()
	}
}

func (e *Env) sampleMemory(ctx context.Context) {
	nodes := e.Nodes()
	if len(nodes) == 0 {
		return
	}
	byContainer := map[string]string{}
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		byContainer[n.Container] = n.Name
		names = append(names, n.Container)
	}
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := e.RT.MemStats(sctx, names...)
	if err != nil {
		return
	}
	e.recordMemSample(out, byContainer)
}

// recordMemSample folds one `<name>\t<used> / <limit>` stats table into the peaks.
func (e *Env) recordMemSample(out string, byContainer map[string]string) {
	total := 0.0
	seen := 0
	b := e.bench
	b.mu.Lock()
	defer b.mu.Unlock()
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		name, usage, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok {
			continue
		}
		used, _, _ := strings.Cut(usage, "/")
		mib, ok := parseSizeMiB(used)
		if !ok {
			continue
		}
		node := byContainer[strings.TrimSpace(name)]
		if node == "" {
			continue
		}
		seen++
		total += mib
		if mib > b.peakNode[node] {
			b.peakNode[node] = mib
		}
	}
	if seen > 0 {
		b.samples++
		if total > b.peakTotal {
			b.peakTotal = total
		}
	}
}

// finishBench stops the sampler, measures disk, and emits the BenchResult.
func (e *Env) finishBench(ctx context.Context) {
	if e.bench == nil {
		return
	}
	e.bench.stop()
	<-e.bench.done
	if e.T.Skipped() {
		return
	}
	e.sampleMemory(ctx) // final sample so short runs still report something

	cps, workers := 0, 0
	containers := make([]string, 0)
	for _, n := range e.Nodes() {
		containers = append(containers, n.Container)
		if n.Role == "controlplane" {
			cps++
		} else {
			workers++
		}
	}
	res := BenchResult{
		Test:          e.T.Name(),
		Passed:        !e.T.Failed(),
		HostOS:        runtime.GOOS,
		HostArch:      runtime.GOARCH,
		WSL:           isWSL(),
		Runtime:       e.RT.Bin,
		Rootless:      e.RT.Rootless,
		DesktopVM:     e.RT.DesktopVM,
		NetworkMode:   e.Mode,
		Store:         e.Cfg.Store,
		Image:         e.Cfg.Image,
		ControlPlanes: cps,
		Workers:       workers,
		WallSeconds:   time.Since(e.Started).Round(time.Second).Seconds(),
	}
	if v, err := e.RT.Version(ctx); err == nil {
		res.RuntimeVersion = v
	}
	e.bench.mu.Lock()
	res.Samples = e.bench.samples
	res.PeakTotalMiB = round1(e.bench.peakTotal)
	res.PeakNodeMiB = map[string]float64{}
	for k, v := range e.bench.peakNode {
		res.PeakNodeMiB[k] = round1(v)
	}
	res.Phases = e.bench.phases
	e.bench.mu.Unlock()
	if len(containers) > 0 {
		dctx, cancel := context.WithTimeout(ctx, time.Minute)
		res.DiskMiB, res.DiskNote = e.RT.DiskUsageMiB(dctx, containers)
		cancel()
		res.DiskMiB = round1(res.DiskMiB)
	}

	path := benchFilePath()
	raw, writeErr, err := recordBenchResult(&res, path)
	if err != nil {
		if path != "" {
			e.T.Errorf("bench: marshal result for requested SIGILS_IT_BENCH_FILE %s: %v", path, err)
		} else {
			e.T.Logf("bench: marshal: %v", err)
		}
		return
	}
	// An explicitly requested results file is an artifact of the run: failing to produce it fails
	// the test rather than silently dropping the measurement.
	if writeErr != nil {
		e.T.Errorf("bench: %v", writeErr)
	}
	e.T.Logf("SIGILS_IT_BENCH %s", raw)
}

// recordBenchResult appends res to path (when set) and returns the JSON to log. When the append
// fails, the returned JSON reports passed=false with write_error set, matching the failed test.
func recordBenchResult(res *BenchResult, path string) (raw []byte, writeErr, err error) {
	raw, err = json.Marshal(res)
	if err != nil || path == "" {
		return raw, nil, err
	}
	if writeErr = appendBenchLine(path, raw); writeErr == nil {
		return raw, nil, nil
	}
	res.Passed = false
	res.WriteError = writeErr.Error()
	raw, err = json.Marshal(res)
	return raw, writeErr, err
}

// benchFilePath returns the operator-requested SIGILS_IT_BENCH_FILE, or "" when unset.
func benchFilePath() string {
	return strings.TrimSpace(os.Getenv("SIGILS_IT_BENCH_FILE"))
}

// appendBenchLine appends raw plus a newline to path, reporting open, write, and close failures.
func appendBenchLine(path string, raw []byte) (err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644) //nolint:gosec // operator-chosen local results file
	if err != nil {
		return fmt.Errorf("open SIGILS_IT_BENCH_FILE %s: %w", path, err)
	}
	defer func() {
		if cErr := f.Close(); cErr != nil && err == nil {
			err = fmt.Errorf("close SIGILS_IT_BENCH_FILE %s: %w", path, cErr)
		}
	}()
	if _, err := fmt.Fprintf(f, "%s\n", raw); err != nil {
		return fmt.Errorf("write SIGILS_IT_BENCH_FILE %s: %w", path, err)
	}
	return nil
}

// checkBenchFileWritable verifies up front that path can be opened for appending, so an
// unwritable results file fails before a long live run instead of after it.
func checkBenchFileWritable(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644) //nolint:gosec // operator-chosen local results file
	if err != nil {
		return fmt.Errorf("open SIGILS_IT_BENCH_FILE %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close SIGILS_IT_BENCH_FILE %s: %w", path, err)
	}
	return nil
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }

// parseSizeMiB parses docker/podman human sizes ("607.9MiB", "1.2GiB", "49.62MB", "512kB", "0B").
func parseSizeMiB(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	i := len(s)
	for i > 0 && (s[i-1] < '0' || s[i-1] > '9') && s[i-1] != '.' {
		i--
	}
	num, err := strconv.ParseFloat(strings.TrimSpace(s[:i]), 64)
	if err != nil {
		return 0, false
	}
	units := map[string]float64{
		"b": 1, "": 1,
		"kib": 1 << 10, "mib": 1 << 20, "gib": 1 << 30, "tib": 1 << 40,
		"kb": 1e3, "mb": 1e6, "gb": 1e9, "tb": 1e12,
	}
	mult, ok := units[strings.ToLower(strings.TrimSpace(s[i:]))]
	if !ok {
		return 0, false
	}
	return num * mult / (1 << 20), true
}

// MemStats returns `<name>\t<used> / <limit>` lines for the given containers.
func (r *ContainerRuntime) MemStats(ctx context.Context, containers ...string) (string, error) {
	args := append([]string{"stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}"}, containers...)
	return r.run(ctx, args...)
}

// Version returns the container engine server version.
func (r *ContainerRuntime) Version(ctx context.Context) (string, error) {
	format := "{{.Server.Version}}"
	if r.IsPodman() {
		format = "{{.Version.Version}}"
	}
	out, err := r.run(ctx, "version", "--format", format)
	return strings.TrimSpace(out), err
}

// DiskUsageMiB sums the containers' writable layers and (docker) their anonymous volumes, where
// Talos keeps /var (containerd images for kubelet/etcd/control plane) and /system/state.
func (r *ContainerRuntime) DiskUsageMiB(ctx context.Context, containers []string) (float64, string) {
	want := map[string]bool{}
	for _, c := range containers {
		want[c] = true
	}
	total := 0.0
	var notes []string
	out, err := r.run(ctx, append([]string{"ps", "-a", "--size", "--format", "{{.Names}}\t{{.Size}}"}, "--filter", "label="+RunLabel)...)
	if err != nil {
		notes = append(notes, "writable layers unavailable")
	} else {
		for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
			name, size, ok := strings.Cut(line, "\t")
			if !ok || !want[strings.TrimSpace(name)] {
				continue
			}
			first, _, _ := strings.Cut(strings.TrimSpace(size), " ")
			if mib, ok := parseSizeMiB(first); ok {
				total += mib
			}
		}
	}
	if r.IsPodman() {
		notes = append(notes, "volumes not measured on podman")
		return total, strings.Join(notes, "; ")
	}
	volumes := map[string]bool{}
	for _, c := range containers {
		vout, err := r.run(ctx, "inspect", "--format", `{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}`, c)
		if err != nil {
			continue
		}
		for v := range strings.FieldsSeq(vout) {
			volumes[v] = true
		}
	}
	dfOut, err := r.run(ctx, "system", "df", "-v", "--format", "{{json .Volumes}}")
	if err != nil {
		notes = append(notes, "volumes unavailable")
		return total, strings.Join(notes, "; ")
	}
	var vols []struct {
		Name string `json:"Name"`
		Size string `json:"Size"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(dfOut)), &vols); err != nil {
		notes = append(notes, "volumes unparseable")
		return total, strings.Join(notes, "; ")
	}
	matched := 0
	for _, v := range vols {
		if !volumes[v.Name] {
			continue
		}
		if mib, ok := parseSizeMiB(v.Size); ok {
			total += mib
			matched++
		}
	}
	notes = append(notes, fmt.Sprintf("%d volumes", matched))
	sort.Strings(notes)
	return total, strings.Join(notes, "; ")
}
