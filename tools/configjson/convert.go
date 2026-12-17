package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	// The messages of the config kinds, registered for the lookup by name.
	_ "github.com/truvity/sluis/v2/gen/go/sluis/config/v2alpha1"
	"github.com/truvity/sluis/v2/kits/go/configpayload"
	"github.com/truvity/sluis/v2/kits/go/registry"
	"github.com/truvity/sluis/v2/tools/internal/jsondoc"
)

// messagePackage is the package of the config kinds' messages: the message of the kind K is messagePackage.K.
const messagePackage = "sluis.config.v2alpha1"

// opaque are the config kinds whose payload is one opaque document in a format of its own (ADR 0066, "sluis declares its
// kinds as data"): Cedar text and policy's vocabulary file. They are not converted.
var opaque = []string{"Policy", "RegulatedPartyPolicy", "GrantVocabulary"}

// idField is the field of a keyed kind's message that carries the item's id. store@ of v2.0.0-alpha.1 filled it from the id
// when it read a source; the state block serves an item as it was signed (ADR 0066), so the converted item states it.
var idField = map[string]string{"Upstream": "name", "InstallationClient": "id"}

// ConvertFile converts the source at path, whose name is `<segment>.yaml`.
func ConvertFile(path string) ([]byte, error) {
	base := filepath.Base(path)
	segment, ok := strings.CutSuffix(base, ".yaml")
	if !ok {
		return nil, errors.New("the name of a source is <segment>.yaml")
	}
	k, ok := registry.KindBySegment(segment)
	if !ok || k.Class != "config" {
		return nil, fmt.Errorf("%q is not the segment of a config kind", segment)
	}
	src, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, err
	}
	return Convert(k.Name, src)
}

// Convert converts the payload of a document of the config kind (its registry name, such as "KeyPlan").
func Convert(kind string, src []byte) ([]byte, error) {
	if slices.Contains(opaque, kind) {
		return nil, fmt.Errorf("%s is an opaque kind: its document keeps its own format and is not converted", kind)
	}
	root, err := configpayload.StrictYAML(src)
	if err != nil {
		return nil, err
	}
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("the document must be a mapping from item id to item")
	}
	var md protoreflect.MessageDescriptor
	var mt protoreflect.MessageType
	if t, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(messagePackage + "." + kind)); err == nil {
		mt, md = t, t.Descriptor()
	}
	doc := &jsondoc.Object{}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		if !configpayload.IsString(k) || k.Value == "" {
			return nil, fmt.Errorf("item %d: the id is not a string", i/2)
		}
		id := k.Value
		var item jsondoc.Value
		if md != nil {
			item, err = typedMessage(v, md, id)
		} else {
			if v.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("%s: an item must be a mapping", id)
			}
			item, err = generic(v, id)
		}
		if err != nil {
			return nil, err
		}
		if err := withID(item, kind, id); err != nil {
			return nil, err
		}
		if mt != nil {
			if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(jsondoc.Marshal(item), mt.New().Interface()); err != nil {
				return nil, fmt.Errorf("%s: the converted item is not a %s in the Protobuf JSON mapping", id, kind)
			}
		}
		doc.Members = append(doc.Members, jsondoc.Member{Key: id, Value: item})
	}
	return jsondoc.Marshal(doc), nil
}

func at(path, key string) string { return path + "." + key }

// withID puts the item's id first in an item of a keyed kind that leaves it out, and refuses one that names another.
func withID(item jsondoc.Value, kind, id string) error {
	f, ok := idField[kind]
	if !ok {
		return nil
	}
	o, ok := item.(*jsondoc.Object)
	if !ok {
		return nil // the check of the mapping below refuses it
	}
	if v, has := o.Get(f); has {
		if s, _ := v.(string); s != id {
			return fmt.Errorf("%s: is not the id of the item", at(id, f))
		}
		return nil
	}
	o.Members = append([]jsondoc.Member{{Key: f, Value: id}}, o.Members...)
	return nil
}

// typedMessage converts a mapping into the message md, by its fields.
func typedMessage(n *yaml.Node, md protoreflect.MessageDescriptor, path string) (*jsondoc.Object, error) {
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: must be a mapping", path)
	}
	out := &jsondoc.Object{}
	seen := map[protoreflect.FieldNumber]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, v := n.Content[i].Value, n.Content[i+1]
		p := at(path, key)
		fd := md.Fields().ByName(protoreflect.Name(key))
		if fd == nil {
			fd = md.Fields().ByJSONName(key)
		}
		if fd == nil {
			return nil, fmt.Errorf("%s: unknown field of %s", p, md.FullName())
		}
		if seen[fd.Number()] {
			return nil, fmt.Errorf("%s: the field is set twice", p)
		}
		seen[fd.Number()] = true
		if configpayload.IsNull(v) {
			continue // a null is the field left out
		}
		val, err := typedField(v, fd, p)
		if err != nil {
			return nil, err
		}
		out.Members = append(out.Members, jsondoc.Member{Key: key, Value: val})
	}
	return out, nil
}

func typedField(n *yaml.Node, fd protoreflect.FieldDescriptor, path string) (jsondoc.Value, error) {
	switch {
	case fd.IsMap():
		if n.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("%s: must be a mapping", path)
		}
		out := &jsondoc.Object{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			p := at(path, k.Value)
			if configpayload.IsNull(v) {
				return nil, fmt.Errorf("%s: a value of a map must not be null", p)
			}
			val, err := typedSingle(v, fd.MapValue(), p)
			if err != nil {
				return nil, err
			}
			out.Members = append(out.Members, jsondoc.Member{Key: k.Value, Value: val})
		}
		return out, nil
	case fd.IsList():
		if n.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("%s: must be a list", path)
		}
		out := jsondoc.Array{}
		for i, e := range n.Content {
			p := fmt.Sprintf("%s[%d]", path, i)
			if configpayload.IsNull(e) {
				return nil, fmt.Errorf("%s: an entry of a list must not be null", p)
			}
			val, err := typedSingle(e, fd, p)
			if err != nil {
				return nil, err
			}
			out = append(out, val)
		}
		return out, nil
	}
	return typedSingle(n, fd, path)
}

// integer is the grammar of a JSON number that is a whole number.
var integer = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

func scalarKind(n *yaml.Node) (configpayload.ScalarKind, bool) {
	if n.Kind != yaml.ScalarNode {
		return 0, false
	}
	return configpayload.ScalarOf(n), true
}

func typedSingle(n *yaml.Node, fd protoreflect.FieldDescriptor, path string) (jsondoc.Value, error) {
	sk, isScalar := scalarKind(n)
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		full := fd.Message().FullName()
		if full == "google.protobuf.Duration" {
			if !isScalar || sk != configpayload.KindString {
				return nil, fmt.Errorf("%s: must be a duration string", path)
			}
			secs, ok := durationSeconds(n.Value)
			if !ok {
				return nil, fmt.Errorf("%s: not a duration: one whole number and one unit of s, m, h or d", path)
			}
			return strconv.FormatInt(secs, 10) + "s", nil
		}
		if strings.HasPrefix(string(full), "google.protobuf.") {
			return nil, fmt.Errorf("%s: the conversion does not know the type %s", path, full)
		}
		return typedMessage(n, fd.Message(), path)
	case protoreflect.StringKind, protoreflect.BytesKind:
		// bytes keep their text: base64url without padding, which the mapping's parsers accept.
		if !isScalar || sk != configpayload.KindString {
			return nil, fmt.Errorf("%s: must be a string", path)
		}
		return n.Value, nil
	case protoreflect.BoolKind:
		if !isScalar || sk != configpayload.KindBool {
			return nil, fmt.Errorf("%s: must be true or false", path)
		}
		return n.Value == "true", nil
	case protoreflect.EnumKind:
		switch {
		case isScalar && sk == configpayload.KindString:
			return n.Value, nil
		case isScalar && sk == configpayload.KindNumber && integer.MatchString(n.Value):
			return json.Number(n.Value), nil
		}
		return nil, fmt.Errorf("%s: must be the name or the number of a value of %s", path, fd.Enum().FullName())
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		if !isScalar || sk != configpayload.KindNumber {
			return nil, fmt.Errorf("%s: must be a number", path)
		}
		return json.Number(n.Value), nil
	}
	// The integers.
	if !isScalar || sk != configpayload.KindNumber || !integer.MatchString(n.Value) {
		return nil, fmt.Errorf("%s: must be a whole number", path)
	}
	var err error
	switch fd.Kind() {
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		_, err = strconv.ParseInt(n.Value, 10, 32)
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		_, err = strconv.ParseInt(n.Value, 10, 64)
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		_, err = strconv.ParseUint(n.Value, 10, 32)
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		_, err = strconv.ParseUint(n.Value, 10, 64)
	default:
		return nil, fmt.Errorf("%s: the conversion does not know the kind %s", path, fd.Kind())
	}
	if err != nil {
		return nil, fmt.Errorf("%s: out of the range of %s", path, fd.Kind())
	}
	return json.Number(n.Value), nil
}

// maxDurationSeconds is the largest google.protobuf.Duration, about 10,000 years.
const maxDurationSeconds = 315_576_000_000

// duration is the grammar of the bootstrap file (bootstrap-file.md, "Durations"): one whole number and one unit.
var duration = regexp.MustCompile(`^([0-9]{1,12})([smhd])$`)

// durationSeconds reads a duration of the bootstrap grammar and returns its whole seconds.
func durationSeconds(s string) (int64, bool) {
	m := duration.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, false
	}
	per := map[string]int64{"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]]
	if n > maxDurationSeconds/per {
		return 0, false
	}
	return n * per, true
}

// generic converts a node of a kind that has no message: a mapping is an object (a null member left out), a list an array,
// and a scalar what the strict profile reads it as.
func generic(n *yaml.Node, path string) (jsondoc.Value, error) {
	switch n.Kind {
	case yaml.MappingNode:
		out := &jsondoc.Object{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if configpayload.IsNull(v) {
				continue
			}
			val, err := generic(v, at(path, k.Value))
			if err != nil {
				return nil, err
			}
			out.Members = append(out.Members, jsondoc.Member{Key: k.Value, Value: val})
		}
		return out, nil
	case yaml.SequenceNode:
		out := jsondoc.Array{}
		for i, e := range n.Content {
			val, err := generic(e, fmt.Sprintf("%s[%d]", path, i))
			if err != nil {
				return nil, err
			}
			out = append(out, val)
		}
		return out, nil
	case yaml.ScalarNode:
		switch configpayload.ScalarOf(n) {
		case configpayload.KindNull:
			return nil, nil
		case configpayload.KindBool:
			return n.Value == "true", nil
		case configpayload.KindNumber:
			return json.Number(n.Value), nil
		}
		return n.Value, nil
	}
	return nil, fmt.Errorf("%s: not plain data", path)
}
