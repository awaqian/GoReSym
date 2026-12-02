// SPDX-License-Identifier: MIT

package wire

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/mandiant/GoReSym/internal/agylab/config"
)

// DiscoveredModel describes one model returned by GET /models.
type DiscoveredModel struct {
	ID            string   `json:"id"`
	Label         string   `json:"label,omitempty"`
	ContextTokens int      `json:"contextTokens,omitempty"`
	Efforts       []string `json:"efforts,omitempty"`
}

// DiscoverModels queries GET <baseUrl>/models (supports OpenAI data[] and SIWC models[]).
func DiscoverModels(ctx context.Context, client *http.Client, baseURL, apiKey string, isChatGPT bool) ([]DiscoveredModel, error) {
	if client == nil {
		client = http.DefaultClient
	}
	target := strings.TrimRight(baseURL, "/") + "/models"
	if isChatGPT && baseURL == "" {
		target = config.SIWCResourceURL + "/models"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GET %s returned HTTP %d: %s", target, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var out []DiscoveredModel
	if items := sliceOfMaps(doc["models"]); len(items) > 0 {
		for _, m := range items {
			if vis, _ := m["visibility"].(string); vis != "" && vis != "list" {
				continue
			}
			id, _ := m["slug"].(string)
			if id == "" {
				id, _ = m["id"].(string)
			}
			if id == "" {
				continue
			}
			lbl, _ := m["display_name"].(string)
			ctxTok := int(numberField(firstNonZero(m["context_window"], m["context_length"], m["max_context_length"])))
			out = append(out, DiscoveredModel{
				ID:            id,
				Label:         lbl,
				ContextTokens: ctxTok,
				Efforts:       extractEfforts(m),
			})
		}
		return out, nil
	}
	for _, m := range sliceOfMaps(doc["data"]) {
		id, _ := m["id"].(string)
		if id == "" {
			continue
		}
		ctxTok := int(numberField(firstNonZero(m["context_window"], m["context_length"], m["max_context_length"])))
		out = append(out, DiscoveredModel{
			ID:            id,
			ContextTokens: ctxTok,
			Efforts:       extractEfforts(m),
		})
	}
	return out, nil
}

func extractEfforts(m map[string]any) []string {
	for _, k := range []string{"supported_reasoning_efforts", "reasoning_efforts"} {
		raw, ok := m[k].([]any)
		if !ok {
			continue
		}
		var out []string
		for _, item := range raw {
			switch t := item.(type) {
			case string:
				out = append(out, t)
			case map[string]any:
				if e, _ := t["effort"].(string); e != "" {
					out = append(out, e)
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

func firstNonZero(vals ...any) any {
	for _, v := range vals {
		if numberField(v) > 0 {
			return v
		}
	}
	return nil
}
