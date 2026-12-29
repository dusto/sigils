package inventory

import (
	"fmt"
	"maps"
	"reflect"
	"sort"

	"github.com/google/cel-go/cel"

	"github.com/dusto/sigils/internal/store"
)

// CELInput is the evaluation context provided to CEL LabelRule expressions.
type CELInput struct {
	Machine     map[string]any
	Facts       map[string]any
	Identifiers []map[string]any
	Topology    map[string]any
}

// BuildCELInput constructs the CEL evaluation map from a Machine and its topology ancestors.
func BuildCELInput(m *store.Machine, ancestors []*store.TopologyNode) CELInput {
	ids := make([]map[string]any, 0, len(m.Identifiers))
	for _, id := range m.Identifiers {
		ids = append(ids, map[string]any{
			"kind":  id.Kind,
			"value": id.Value,
		})
	}
	topoMap := make(map[string]any)
	metaMap := make(map[string]any)
	for _, n := range ancestors {
		topoMap[n.Kind] = n.Name
		maps.Copy(metaMap, n.Metadata)
	}
	topoMap["metadata"] = metaMap

	facts := m.Facts
	if facts == nil {
		facts = map[string]any{}
	}
	return CELInput{
		Machine: map[string]any{
			"id":            m.ID,
			"name":          m.Name,
			"fqdn":          m.FQDN,
			"provider_type": m.ProviderType,
		},
		Facts:       facts,
		Identifiers: ids,
		Topology:    topoMap,
	}
}

// CELEngine compiles and evaluates LabelRule expressions against machine facts/identifiers/topology.
type CELEngine struct {
	env *cel.Env
}

// NewCELEngine initializes the CEL environment for LabelRules.
func NewCELEngine() (*CELEngine, error) {
	env, err := cel.NewEnv(
		cel.Variable("machine", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("facts", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("identifiers", cel.ListType(cel.MapType(cel.StringType, cel.DynType))),
		cel.Variable("topology", cel.MapType(cel.StringType, cel.DynType)),
	)
	if err != nil {
		return nil, fmt.Errorf("create CEL environment: %w", err)
	}
	return &CELEngine{env: env}, nil
}

// EvaluateExpression evaluates a single CEL expression returning a map of labels (empty map if condition does not match).
func (e *CELEngine) EvaluateExpression(expr string, input CELInput) (map[string]string, error) {
	ast, issues := e.env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		return nil, fmt.Errorf("%w: compile CEL rule: %w", store.ErrInvalidArgument, issues.Err())
	}
	prg, err := e.env.Program(ast)
	if err != nil {
		return nil, fmt.Errorf("%w: instantiate CEL program: %w", store.ErrInvalidArgument, err)
	}
	out, _, err := prg.Eval(map[string]any{
		"machine":     nonNilMap(input.Machine),
		"facts":       nonNilMap(input.Facts),
		"identifiers": nonNilSlice(input.Identifiers),
		"topology":    nonNilMap(input.Topology),
	})
	if err != nil {
		return nil, fmt.Errorf("evaluate CEL expression: %w", err)
	}

	raw := out.Value()
	if raw == nil {
		return map[string]string{}, nil
	}
	result := make(map[string]string)
	switch m := raw.(type) {
	case map[string]string:
		maps.Copy(result, m)
	case map[string]any:
		for k, v := range m {
			result[k] = fmt.Sprint(v)
		}
	case map[any]any:
		for k, v := range m {
			result[fmt.Sprint(k)] = fmt.Sprint(v)
		}
	default:
		// Handle ref.Val map types returned by cel-go.
		if rv, ok := raw.(map[string]any); ok {
			for k, v := range rv {
				result[k] = fmt.Sprint(v)
			}
			return result, nil
		}
		native, err := out.ConvertToNative(mapAnyType)
		if err != nil {
			return nil, fmt.Errorf("CEL rule must return a map<string, string>, got %T", raw)
		}
		for k, v := range native.(map[string]any) {
			result[k] = fmt.Sprint(v)
		}
	}
	return result, nil
}

var mapAnyType = reflect.TypeFor[map[string]any]()

// EvaluateRules evaluates all enabled LabelRules in priority ASC, name ASC order and merges derived auto_labels.
func (e *CELEngine) EvaluateRules(rules []*store.LabelRule, input CELInput) (map[string]string, error) {
	sorted := append([]*store.LabelRule(nil), rules...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority < sorted[j].Priority
		}
		return sorted[i].Name < sorted[j].Name
	})
	merged := make(map[string]string)
	for _, r := range sorted {
		if !r.Enabled {
			continue
		}
		derived, err := e.EvaluateExpression(r.Expression, input)
		if err != nil {
			return nil, fmt.Errorf("label rule %q: %w", r.Name, err)
		}
		maps.Copy(merged, derived)
	}
	return merged, nil
}

func nonNilMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func nonNilSlice(s []map[string]any) []map[string]any {
	if s == nil {
		return []map[string]any{}
	}
	return s
}
