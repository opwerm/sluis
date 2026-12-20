package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/opwerm/sluis/v2/kits/go/registry"
)

// The committed documents of the local installation are what this tool writes: each reads in the Protobuf JSON mapping
// into its kind's message, unknown fields refused, and every config kind of the registry has one.
func TestTheLocalDocumentsReadInTheMapping(t *testing.T) {
	dir := "../../tests/installations/local/config"
	for _, k := range registry.Kinds() {
		if k.Class != "config" {
			continue
		}
		switch k.Name {
		case "Policy":
			if _, err := os.Stat(filepath.Join(dir, "policy.cedar")); err != nil {
				t.Errorf("Policy: %v", err)
			}
			continue
		case "GrantVocabulary":
			if _, err := os.Stat(filepath.Join(dir, "grant-vocabulary.yaml")); err != nil {
				t.Errorf("GrantVocabulary: %v", err)
			}
			continue
		case "RegulatedPartyPolicy":
			continue // opaque, and the local installation has no regulated party
		}
		b, err := os.ReadFile(filepath.Join(dir, k.Segment+".json"))
		if err != nil {
			t.Errorf("%s: %v", k.Name, err)
			continue
		}
		var items map[string]json.RawMessage
		if err := json.Unmarshal(b, &items); err != nil {
			t.Errorf("%s.json: %v", k.Segment, err)
			continue
		}
		mt, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(messagePackage + "." + k.Name))
		if err != nil {
			continue // an untyped kind: that it is JSON is all the mapping can say
		}
		for id, item := range items {
			if err := (protojson.UnmarshalOptions{}).Unmarshal(item, mt.New().Interface()); err != nil {
				t.Errorf("%s.json: %s: %v", k.Segment, id, err)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "key-plan.yaml")); err == nil {
		t.Error("key-plan.yaml is still beside key-plan.json")
	}
}
