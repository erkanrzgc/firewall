package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

const maxPolicyBytes = 4 << 20

func Parse(data []byte) (*Policy, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("policy is empty")
	}
	if len(data) > maxPolicyBytes {
		return nil, fmt.Errorf("policy exceeds %d bytes", maxPolicyBytes)
	}

	var p Policy
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("decode JSON policy: %w", err)
		}
		if err := ensureEOF(dec); err != nil {
			return nil, err
		}
	} else {
		dec := yaml.NewDecoder(bytes.NewReader(trimmed))
		dec.KnownFields(true)
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("decode YAML policy: %w", err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			if err == nil {
				return nil, fmt.Errorf("policy must contain exactly one YAML document")
			}
			return nil, fmt.Errorf("decode YAML policy: %w", err)
		}
	}
	return &p, nil
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("policy must contain exactly one JSON value")
		}
		return fmt.Errorf("decode JSON policy: %w", err)
	}
	return nil
}
