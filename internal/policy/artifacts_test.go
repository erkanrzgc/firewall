package policy

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestPublishedPolicyArtifacts(t *testing.T) {
	schema, err := os.ReadFile("../../schema/policy-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(schema, &decoded); err != nil {
		t.Fatalf("JSON Schema is invalid JSON: %v", err)
	}
	if decoded["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Fatalf("unexpected schema dialect: %v", decoded["$schema"])
	}

	example, err := os.ReadFile("../../examples/workstation-audit.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(example)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(p, nil); err != nil {
		t.Fatal(err)
	}

	proto, err := os.ReadFile("../../api/v1/firewall.proto")
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{
		"GetCapabilities", "ValidatePolicy", "PlanPolicy", "ApplyPolicy",
		"ConfirmApply", "Rollback", "GetStatus", "GetDrift", "GetPolicy", "WatchEvents",
	} {
		if !strings.Contains(string(proto), "rpc "+operation+"(") {
			t.Errorf("protobuf contract is missing %s", operation)
		}
	}
}
