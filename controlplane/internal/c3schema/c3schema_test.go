package c3schema

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestExtract(t *testing.T) {
	doc := `components:
  schemas:
    Site: {type: object, properties: {name: {$ref: '#/components/schemas/Name'}}}
    Policy: {type: object}
    Exception: {type: object}
    EngineConfig: {type: object, properties: {engine: {$ref: '#/components/schemas/Name'}}}
    Name: {type: string}
    Unused: {type: string}
`
	out, err := Extract([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Components struct{ Schemas map[string]any }
	}
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Components.Schemas) != 5 || v.Components.Schemas["Unused"] != nil || v.Components.Schemas["Name"] == nil {
		t.Errorf("schemas: %v", v.Components.Schemas)
	}
	if again, _ := Extract([]byte(doc)); string(again) != string(out) {
		t.Error("not deterministic")
	}
	bad := strings.Replace(doc, "    Name: {type: string}\n", "", 1)
	if _, err := Extract([]byte(bad)); err == nil || !strings.Contains(err.Error(), "schema Name is referenced but not defined") {
		t.Errorf("missing: %v", err)
	}
}
