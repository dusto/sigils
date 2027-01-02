package rollout_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"gopkg.in/yaml.v3"

	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/talos"
	"github.com/dusto/sigils/internal/versions"
)

// recordingRegisterer captures every collector registered on it.
type recordingRegisterer struct{ cs []prometheus.Collector }

func (r *recordingRegisterer) Register(c prometheus.Collector) error {
	r.cs = append(r.cs, c)
	return nil
}

func (r *recordingRegisterer) MustRegister(cs ...prometheus.Collector) { r.cs = append(r.cs, cs...) }

func (r *recordingRegisterer) Unregister(prometheus.Collector) bool { return true }

var fqName = regexp.MustCompile(`fqName: "([^"]+)"`)

func describeNames(cs []prometheus.Collector) map[string]bool {
	out := map[string]bool{}
	ch := make(chan *prometheus.Desc, 64)
	go func() {
		defer close(ch)
		for _, c := range cs {
			c.Describe(ch)
		}
	}()
	for d := range ch {
		if m := fqName.FindStringSubmatch(d.String()); m != nil {
			out[m[1]] = true
		}
	}
	return out
}

// TestAlertRulesReferenceExportedMetrics keeps docs/operations/prometheus/rollout-rules.yaml in
// step with the metrics Sigils exports.
func TestAlertRulesReferenceExportedMetrics(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "operations", "prometheus", "rollout-rules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Spec struct {
			Groups []struct {
				Rules []struct {
					Alert string `yaml:"alert"`
					Expr  string `yaml:"expr"`
				} `yaml:"rules"`
			} `yaml:"groups"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(t.Context(), filepath.Join(t.TempDir(), "rules.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	rec := &recordingRegisterer{}
	rollout.NewMetrics(rec)
	talos.NewRenderMetrics(rec)
	versions.NewMetrics(rec)
	known := describeNames(append(rec.cs, rollout.NewCollector(st, nil)))
	metricRef := regexp.MustCompile(`\bsigils_[a-z_]+\b`)
	rules := 0
	for _, g := range doc.Spec.Groups {
		for _, r := range g.Rules {
			rules++
			for _, name := range metricRef.FindAllString(r.Expr, -1) {
				base := name
				for _, suffix := range []string{"_bucket", "_sum", "_count"} {
					base = strings.TrimSuffix(base, suffix)
				}
				if !known[name] && !known[base] {
					t.Errorf("alert %s references unknown metric %s", r.Alert, name)
				}
			}
		}
	}
	if rules < 10 {
		t.Fatalf("parsed %d rules, want the full rule set", rules)
	}
}
