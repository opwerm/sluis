package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/truvity/sluis/v2/tools/internal/jsondoc"
)

// Edit changes the harness's copy of the config sources in dir, in place and structurally, for what only a preset or a board
// run has (deploy/local/local.sh config_source, deploy/boards/prepare.sh): purposes are added to the KeyPlan, each a JSON
// object of a KeyPurposePlan, before the purpose `data` (the plan lists the keys of the key store first), and tokenCert turns
// the Boundary's token certificate on. A purpose the plan already lists, and a source that is not of the expected shape, are
// errors: the harness and the committed sources must not drift apart unseen. The committed sources are never the dir.
func Edit(dir string, purposes []string, tokenCert bool) error {
	if len(purposes) > 0 {
		if err := editFile(filepath.Join(dir, "key-plan.json"), func(doc jsondoc.Value) error { return addPurposes(doc, purposes) }); err != nil {
			return fmt.Errorf("key-plan.json: %w", err)
		}
	}
	if tokenCert {
		if err := editFile(filepath.Join(dir, "boundary.json"), turnTokenCertificateOn); err != nil {
			return fmt.Errorf("boundary.json: %w", err)
		}
	}
	return nil
}

func editFile(path string, change func(jsondoc.Value) error) error {
	b, err := os.ReadFile(path) //nolint:gosec // the harness's copy of the sources
	if err != nil {
		return err
	}
	doc, err := jsondoc.Parse(b)
	if err != nil {
		return err
	}
	if err := change(doc); err != nil {
		return err
	}
	return writeAtomic(path, jsondoc.Marshal(doc), 0o644)
}

func addPurposes(doc jsondoc.Value, purposes []string) error {
	item, err := defaultItem(doc)
	if err != nil {
		return err
	}
	v, _ := item.Get("purposes")
	list, ok := v.(jsondoc.Array)
	if !ok {
		return errors.New("the item default has no list of purposes")
	}
	nameOf := func(e jsondoc.Value) string {
		o, _ := e.(*jsondoc.Object)
		if o == nil {
			return ""
		}
		p, _ := o.Get("purpose")
		s, _ := p.(string)
		return s
	}
	for i, p := range purposes {
		v, err := jsondoc.Parse([]byte(p))
		o, isObject := v.(*jsondoc.Object)
		if err != nil || !isObject || nameOf(o) == "" {
			return fmt.Errorf("-purpose %d is not a JSON object with a purpose", i)
		}
		name := nameOf(o)
		if slices.ContainsFunc(list, func(e jsondoc.Value) bool { return nameOf(e) == name }) {
			return fmt.Errorf("the plan already lists the purpose %q", name)
		}
		at := slices.IndexFunc(list, func(e jsondoc.Value) bool { return nameOf(e) == "data" })
		if at < 0 {
			at = len(list)
		}
		list = slices.Insert(list, at, jsondoc.Value(o))
	}
	item.Set("purposes", list)
	return nil
}

func turnTokenCertificateOn(doc jsondoc.Value) error {
	item, err := defaultItem(doc)
	if err != nil {
		return err
	}
	if _, ok := item.Get("token_certificate"); ok {
		return errors.New("the source already names token_certificate; the committed Boundary leaves it out, as the core does")
	}
	// After the default tenant, where the preset has always put it, or at the end.
	at := slices.IndexFunc(item.Members, func(m jsondoc.Member) bool { return m.Key == "default_tenant" })
	if at < 0 {
		item.Set("token_certificate", true)
		return nil
	}
	item.Members = slices.Insert(item.Members, at+1, jsondoc.Member{Key: "token_certificate", Value: true})
	return nil
}
