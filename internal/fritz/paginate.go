package fritz

import (
	"encoding/json"
	"slices"
	"strings"
)

const (
	DefaultLimit    = 50
	MaxLimit        = 200
	DefaultMaxBytes = 65536
	MaxAllowedBytes = 262144
	minMaxBytes     = 1024
)

// CallOptions configures an endpoint invocation and response shaping.
type CallOptions struct {
	Args     map[string]string
	Offset   int
	Limit    int
	Fields   []string
	MaxBytes int
}

// CallResult wraps a sanitized, paged, size-bounded FRITZ!Box response.
type CallResult struct {
	EndpointID    string `json:"endpoint_id"`
	API           API    `json:"api"`
	TotalCount    int    `json:"total_count"`
	Offset        int    `json:"offset"`
	Limit         int    `json:"limit"`
	ReturnedCount int    `json:"returned_count"`
	HasMore       bool   `json:"has_more"`
	Truncated     bool   `json:"truncated,omitempty"`
	Hint          string `json:"hint,omitempty"`
	Data          any    `json:"data"`
}

func normalizeLimit(limit int) int {
	if limit <= 0 {
		return DefaultLimit
	}
	return min(limit, MaxLimit)
}

func normalizeMaxBytes(maxBytes int) int {
	if maxBytes <= 0 {
		return DefaultMaxBytes
	}
	return min(max(maxBytes, minMaxBytes), MaxAllowedBytes)
}

func normalizeFields(fields []string) []string {
	var out []string
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// page cuts one page out of items and keeps it within maxBytes of JSON.
func page[T any](items []T, offset, limit, maxBytes int) (out []T, truncated bool) {
	offset = min(max(offset, 0), len(items))
	out = items[offset:min(offset+normalizeLimit(limit), len(items))]
	if len(out) == 0 {
		return []T{}, false
	}
	return fitListToBytes(out, maxBytes)
}

// ShapeResponse applies paging, field projection and size capping to an
// already-sanitized payload.
func ShapeResponse(raw any, ep Endpoint, opts CallOptions) CallResult {
	maxBytes := normalizeMaxBytes(opts.MaxBytes)
	fields := normalizeFields(opts.Fields)
	res := CallResult{EndpointID: ep.ID, API: ep.API}

	if items, ok := raw.([]any); ok {
		if len(fields) > 0 {
			projected := make([]any, len(items))
			for i, item := range items {
				projected[i] = projectFields(item, fields)
			}
			items = projected
		}
		res.TotalCount = len(items)
		res.Offset = max(opts.Offset, 0)
		res.Limit = normalizeLimit(opts.Limit)
		got, truncated := page(items, opts.Offset, opts.Limit, maxBytes)
		res.Data, res.ReturnedCount, res.Truncated = got, len(got), truncated
		res.HasMore = res.Offset+len(got) < len(items)
		if truncated {
			res.Hint = "Response truncated to fit max_bytes; use a smaller limit, higher offset, or pass fields to select specific keys."
		}
		return res
	}

	shaped := raw
	if len(fields) > 0 {
		shaped = projectFields(shaped, fields)
	}
	res.TotalCount, res.ReturnedCount, res.Limit = 1, 1, 1
	res.Data = shaped
	if b, err := json.Marshal(shaped); err == nil && len(b) > maxBytes {
		res.Truncated = true
		res.ReturnedCount = 0
		res.Hint = "Response exceeded max_bytes; pass fields to select specific top-level keys or increase max_bytes."
		summary := map[string]any{"_truncated": true, "_size_bytes": len(b)}
		if m, ok := shaped.(map[string]any); ok {
			summary["_available_fields"] = sortedMapKeys(m)
		}
		res.Data = summary
	}
	return res
}

func projectFields(v any, fields []string) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		if val, exists := m[f]; exists {
			out[f] = val
		}
	}
	return out
}

func fitListToBytes[T any](items []T, maxBytes int) ([]T, bool) {
	b, err := json.Marshal(items)
	if err == nil && len(b) <= maxBytes {
		return items, false
	}

	// Binary search for the largest prefix whose JSON encoding fits within maxBytes.
	lo, hi := 0, len(items)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		b, err := json.Marshal(items[:mid])
		if err == nil && len(b) <= maxBytes {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return items[:lo], true
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
