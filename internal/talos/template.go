package talos

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"text/template"

	"github.com/siderolabs/talos/pkg/machinery/config/configpatcher"
	"gopkg.in/yaml.v3"
)

// TemplateMachineContext exposes typed Machine fields to opt-in patch templates (S-0006 R2).
type TemplateMachineContext struct {
	ID                string
	Name              string
	FQDN              string
	Role              string
	ProviderType      string
	ManagementAddress string
	Facts             map[string]any
	Labels            map[string]string
	Identifiers       map[string][]string
}

// TemplateClusterContext exposes typed Cluster fields to opt-in patch templates (S-0006 R2).
type TemplateClusterContext struct {
	ID                string
	Name              string
	Endpoint          string
	TalosVersion      string
	KubernetesVersion string
	InstallerImage    string
	SchematicID       string
}

// TemplateTopologyContext exposes typed Topology placement & metadata to opt-in patch templates (S-0006 R2).
type TemplateTopologyContext struct {
	Nodes    map[string]string
	Metadata map[string]any
	Path     string
}

// TemplateContext is the complete typed evaluation context passed to Go text/template patches.
type TemplateContext struct {
	Machine  TemplateMachineContext
	Cluster  TemplateClusterContext
	Topology TemplateTopologyContext
}

var templateFuncs = template.FuncMap{
	"join": func(sep string, elems []string) string {
		return strings.Join(elems, sep)
	},
	"default": func(defVal, val any) any {
		if val == nil {
			return defVal
		}
		if s, ok := val.(string); ok && s == "" {
			return defVal
		}
		return val
	},
	"toYaml": func(v any) (string, error) {
		b, err := yaml.Marshal(v)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\n"), nil
	},
	"cidrHost": cidrHost,
}

// cidrHost calculates the Nth host IP address within a CIDR prefix (IPv4 or IPv6).
func cidrHost(cidr string, hostNum int) (string, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return "", fmt.Errorf("cidrHost: invalid CIDR %q: %w", cidr, err)
	}
	if hostNum < 0 {
		return "", fmt.Errorf("cidrHost: hostNum must be >= 0, got %d", hostNum)
	}
	addr := prefix.Masked().Addr()
	for range hostNum {
		addr = addr.Next()
		if !prefix.Contains(addr) {
			return "", fmt.Errorf("cidrHost: host %d overflows prefix %s", hostNum, cidr)
		}
	}
	return addr.String(), nil
}

// RenderPatchTemplate evaluates an opt-in Go text/template patch strictly with missingkey=error (S-0006 R2).
func RenderPatchTemplate(name, content string, ctx TemplateContext) (string, error) {
	tmpl, err := template.New(name).Funcs(templateFuncs).Option("missingkey=error").Parse(content)
	if err != nil {
		return "", fmt.Errorf("parse template patch %q: %w", name, err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, ctx); err != nil {
		return "", fmt.Errorf("execute template patch %q: %w", name, err)
	}
	return buf.String(), nil
}

// ValidateStaticPatch validates a static strategic or JSON6902 patch via Talos configpatcher.LoadPatch.
func ValidateStaticPatch(content string) error {
	if strings.TrimSpace(content) == "" {
		return fmt.Errorf("patch content is empty")
	}
	if _, err := configpatcher.LoadPatch([]byte(content)); err != nil {
		return fmt.Errorf("invalid Talos patch: %w", err)
	}
	return nil
}
