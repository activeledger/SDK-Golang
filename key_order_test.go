package activeledger_test

import (
	"encoding/json"
	"os"
	"testing"

	activeledger "github.com/activeledger/SDK-Golang/v2"
)

// Canonical key order, against the published vectors.
//
// What gets signed is JSON.stringify($tx) and the ledger verifies against a
// re-stringified $tx. JavaScript writes array-index keys first in ascending
// order and the rest in insertion order, so a signer that keeps pure
// insertion order is refused as 1220 for {"b":1,"2":2}.

// buildKeyOrderInput turns a vector's ordered-pairs input into SDK values:
// {"object": [[key, value], ...]} is an *Object built in that order,
// {"array": [...]} is a []Value and anything else is a JSON scalar.
func buildKeyOrderInput(t *testing.T, spec interface{}) activeledger.Value {
	t.Helper()
	m, ok := spec.(map[string]interface{})
	if !ok {
		return spec
	}
	if pairs, ok := m["object"].([]interface{}); ok {
		obj := activeledger.NewObject()
		for _, p := range pairs {
			pair := p.([]interface{})
			obj.Set(pair[0].(string), buildKeyOrderInput(t, pair[1]))
		}
		return obj
	}
	if items, ok := m["array"].([]interface{}); ok {
		out := make([]activeledger.Value, len(items))
		for i, item := range items {
			out[i] = buildKeyOrderInput(t, item)
		}
		return out
	}
	t.Fatalf("unexpected vector input %v", spec)
	return nil
}

func TestKeyOrderMatchesTheReference(t *testing.T) {
	raw, err := os.ReadFile("testdata/key-order-vectors.json")
	if err != nil {
		t.Fatalf("key-order-vectors.json: %v", err)
	}
	var doc struct {
		Vectors []struct {
			Name     string      `json:"name"`
			Input    interface{} `json:"input"`
			Expected string      `json:"expected"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("key-order-vectors.json: %v", err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatal("no key order vectors - the test would pass by not running")
	}
	for _, v := range doc.Vectors {
		got, err := activeledger.CanonicalJSON(buildKeyOrderInput(t, v.Input))
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if got != v.Expected {
			t.Errorf("%s:\n got %s\nwant %s", v.Name, got, v.Expected)
		}
	}
}

// Reordering is only how the object is written. Keys() still reports the
// order the caller used.
func TestKeyOrderDoesNotChangeTheObject(t *testing.T) {
	obj := activeledger.NewObject().Set("b", 1).Set("2", 2)
	if got, _ := activeledger.CanonicalJSON(obj); got != `{"2":2,"b":1}` {
		t.Errorf("got %s", got)
	}
	if keys := obj.Keys(); keys[0] != "b" || keys[1] != "2" {
		t.Errorf("Keys() changed: %v", keys)
	}
}
