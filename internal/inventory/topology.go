package inventory

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/dusto/sigils/internal/store"
)

// ParseTopologyPath parses a slash-delimited path like "site:dc1 / cab-pair:pair-01 / cabinet:cab-01a".
func ParseTopologyPath(path string) ([]store.TopologySegment, error) {
	parts := strings.Split(path, "/")
	out := make([]store.TopologySegment, 0, len(parts))
	for _, raw := range parts {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		kv := strings.SplitN(p, ":", 2)
		if len(kv) != 2 || strings.TrimSpace(kv[0]) == "" || strings.TrimSpace(kv[1]) == "" {
			return nil, fmt.Errorf("%w: invalid topology path segment %q (expected kind:name)", store.ErrInvalidArgument, p)
		}
		out = append(out, store.TopologySegment{
			Kind: strings.TrimSpace(kv[0]),
			Name: strings.TrimSpace(kv[1]),
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: topology path is empty", store.ErrInvalidArgument)
	}
	return out, nil
}

// EnsureTopologyPath walks segments top-down inside a transaction, reusing existing ancestor nodes
// untouched and auto-creating missing nodes with source="auto" (S-0004 R1).
func EnsureTopologyPath(ctx context.Context, s store.Store, segments []store.TopologySegment) (*store.TopologyNode, error) {
	if len(segments) == 0 {
		return nil, fmt.Errorf("%w: at least one topology segment is required", store.ErrInvalidArgument)
	}
	var leaf *store.TopologyNode
	err := s.WithTx(ctx, func(tx store.Store) error {
		var parentID *string
		for _, seg := range segments {
			kind := strings.TrimSpace(seg.Kind)
			name := strings.TrimSpace(seg.Name)
			if kind == "" || name == "" {
				return fmt.Errorf("%w: topology segment kind and name are required", store.ErrInvalidArgument)
			}
			existing, err := tx.FindTopologyNode(ctx, parentID, kind, name)
			if err == nil {
				id := existing.ID
				parentID = &id
				leaf = existing
				continue
			}
			if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			node := &store.TopologyNode{
				Kind:       kind,
				Name:       name,
				ParentID:   parentID,
				Labels:     cloneStrMap(seg.Labels),
				Metadata:   cloneAnyMap(seg.Metadata),
				Source:     "auto",
				ExternalID: seg.ExternalID,
			}
			if err := tx.CreateTopologyNode(ctx, node); err != nil {
				return err
			}
			id := node.ID
			parentID = &id
			leaf = node
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return leaf, nil
}

// Ancestors returns the chain of TopologyNodes from root to nodeID (inclusive).
func Ancestors(ctx context.Context, s store.Store, nodeID string) ([]*store.TopologyNode, error) {
	if nodeID == "" {
		return nil, nil
	}
	var rev []*store.TopologyNode
	visited := make(map[string]struct{})
	cur := nodeID
	for cur != "" {
		if _, loop := visited[cur]; loop {
			return nil, fmt.Errorf("topology cycle detected at node %s", cur)
		}
		visited[cur] = struct{}{}
		node, err := s.GetTopologyNode(ctx, cur)
		if err != nil {
			return nil, err
		}
		rev = append(rev, node)
		if node.ParentID == nil {
			break
		}
		cur = *node.ParentID
	}
	// Reverse to root -> leaf order.
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev, nil
}

// DescendantIDs returns nodeID and all its descendant topology node IDs.
func DescendantIDs(ctx context.Context, s store.Store, rootID string) (map[string]struct{}, error) {
	nodes, err := s.ListTopologyNodes(ctx)
	if err != nil {
		return nil, err
	}
	children := make(map[string][]string)
	for _, n := range nodes {
		if n.ParentID != nil && *n.ParentID != "" {
			children[*n.ParentID] = append(children[*n.ParentID], n.ID)
		}
	}
	out := map[string]struct{}{rootID: {}}
	queue := []string{rootID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range children[cur] {
			if _, seen := out[child]; !seen {
				out[child] = struct{}{}
				queue = append(queue, child)
			}
		}
	}
	return out, nil
}

// MergedMetadata computes inherited metadata from root -> leaf ancestors plus secondary links (priority ASC).
func MergedMetadata(primaryAncestors []*store.TopologyNode, secondaryNodes []*store.TopologyNode) map[string]any {
	out := make(map[string]any)
	for _, n := range primaryAncestors {
		maps.Copy(out, n.Metadata)
	}
	for _, n := range secondaryNodes {
		maps.Copy(out, n.Metadata)
	}
	return out
}

func cloneStrMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	maps.Copy(out, in)
	return out
}

func cloneAnyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	maps.Copy(out, in)
	return out
}
