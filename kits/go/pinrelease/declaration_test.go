package pinrelease

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// A declaration names signing keys, nodes by the label of their pair, or both. What names neither is refused when it is delivered, and
// is the empty list of the source.
//
// verifies: REQ-KEYS-350
func TestADeclarationNamesKeysAndNodes(t *testing.T) {
	const (
		kid   = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
		label = "wjgghbj62gvqm4cmda277jtyslkavo5536hifl5m2hrzi6p5j2aa"
		other = "777777777777777777777777777777777777777777777777777q"
	)
	doc := func(kids, recipients string) string {
		return "boundary: dev\nkids: [" + kids + "]\n" + recipients + "reason: lost-board\n"
	}
	for _, c := range []struct {
		name, doc        string
		least            int
		kids, recipients []string
		path             string // of the refusal
	}{
		{"a key", doc(kid, ""), 1, []string{kid}, nil, ""},
		{"a node", doc("", "recipients: ["+label+"]\n"), 1, nil, []string{label}, ""},
		{"both", doc(kid, "recipients: ["+label+", "+other+"]\n"), 1, []string{kid}, []string{label, other}, ""},
		{"the empty list of the source", doc("", "recipients: []\n"), 0, nil, nil, ""},
		{"nothing", doc("", ""), 1, nil, nil, "kids"},
		{"nothing, with an empty list of nodes", doc("", "recipients: []\n"), 1, nil, nil, "kids"},
		{"no list of keys", "boundary: dev\nrecipients: [" + label + "]\nreason: lost-board\n", 1, nil, nil, "kids"},
		{"a node by a thumbprint", doc("", "recipients: ["+kid+"]\n"), 1, nil, nil, "recipients[0]"},
		{"a label in upper case", doc("", "recipients: ["+strings.ToUpper(label)+"]\n"), 1, nil, nil, "recipients[0]"},
		{"a node twice", doc("", "recipients: ["+label+", "+label+"]\n"), 1, nil, nil, "recipients[1]"},
		{"nodes that are no list", doc(kid, "recipients: "+label+"\n"), 1, nil, nil, "recipients"},
	} {
		d, err := DecodeDeclaration([]byte(c.doc), c.least)
		if c.path != "" {
			var de *DeclarationError
			if d != nil || !errors.As(err, &de) || de.Path != c.path {
				t.Errorf("%s: %v, %v; want a refusal at %s", c.name, d, err, c.path)
			}
			continue
		}
		if err != nil || !slices.Equal(d.GetKids(), c.kids) || !slices.Equal(d.GetRecipients(), c.recipients) {
			t.Errorf("%s: %v, %v", c.name, d, err)
		}
	}
}
