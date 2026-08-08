package guard

import (
	"encoding/json"
)

// parseSetElements extracts element values from `nft -j list set` JSON.
func parseSetElements(data []byte) []string {
	var root struct {
		Nftables []struct {
			Set *struct {
				Elements []map[string]any `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(data, &root); err != nil {
		return nil
	}
	var result []string
	for _, item := range root.Nftables {
		if item.Set == nil {
			continue
		}
		for _, element := range item.Set.Elements {
			if val, ok := element["val"]; ok {
				if text, ok := val.(string); ok {
					result = append(result, text)
				}
			}
		}
	}
	return result
}
