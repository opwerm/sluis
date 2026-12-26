package main

import (
	"strconv"
	"testing"
)

// realCardSerial decides whether the test against a real card (realcard_test.go) may run here. It returns the serial number of the test
// card and the name of its reader, or why the test must not run: a refusal is a failure, and no refusal with serial 0 is a skip, because
// nobody named a card. A card is named by both: the reader says which card is connected to, so that no other card is touched, and the
// serial says that the card in it is the test card. With CI set the test runs only in a run started by hand (workflow_dispatch) that
// also sets SLUIS_YUBIKEY_HARDWARE_RUN=1, which .github/workflows/hardware.yaml does and no other workflow. This file has no build tag
// and reaches no card, so ordinary CI holds the rule.
func realCardSerial(getenv func(string) string) (serial uint32, reader, refusal string) {
	text, reader := getenv("SLUIS_YUBIKEY_SERIAL"), getenv("SLUIS_YUBIKEY_READER")
	if text == "" {
		if reader != "" {
			return 0, "", "SLUIS_YUBIKEY_READER names a reader and SLUIS_YUBIKEY_SERIAL names no card"
		}
		return 0, "", ""
	}
	switch getenv("CI") {
	case "", "false", "0":
	default:
		if getenv("SLUIS_YUBIKEY_HARDWARE_RUN") != "1" || getenv("GITHUB_EVENT_NAME") != "workflow_dispatch" {
			return 0, "", "CI is set: the test against a real card is started by hand"
		}
	}
	n, err := strconv.ParseUint(text, 10, 32)
	if err != nil || n == 0 {
		return 0, "", "SLUIS_YUBIKEY_SERIAL is not the serial number of a card"
	}
	if reader == "" {
		return 0, "", "SLUIS_YUBIKEY_READER does not name the reader of the test card"
	}
	return uint32(n), reader, ""
}

func TestTheRealCardIsNamedAndTheRunIsStartedByHand(t *testing.T) {
	const name = "Example Reader 00 00"
	for _, c := range []struct {
		serial, reader, ci, optIn, event string
		want                             uint32
		refused                          bool
	}{
		{serial: ""},
		{serial: "", ci: "true", optIn: "1", event: "workflow_dispatch"},
		{serial: "", reader: name, refused: true},
		{serial: "1234567", reader: name, want: 1234567},
		{serial: "1234567", refused: true},
		{serial: "1234567", reader: name, ci: "false", want: 1234567},
		{serial: "1234567", reader: name, ci: "0", want: 1234567},
		{serial: "1234567", reader: name, ci: "true", refused: true},
		{serial: "1234567", reader: name, ci: "true", optIn: "1", refused: true},
		{serial: "1234567", reader: name, ci: "true", event: "workflow_dispatch", refused: true},
		{serial: "1234567", reader: name, ci: "true", optIn: "1", event: "push", refused: true},
		{serial: "1234567", reader: name, ci: "true", optIn: "1", event: "pull_request", refused: true},
		{serial: "1234567", reader: name, ci: "true", optIn: "true", event: "workflow_dispatch", refused: true},
		{serial: "1234567", reader: name, ci: "true", optIn: "1", event: "workflow_dispatch", want: 1234567},
		{serial: "1234567", ci: "true", optIn: "1", event: "workflow_dispatch", refused: true},
		{serial: "0", reader: name, refused: true},
		{serial: "any", reader: name, refused: true},
		{serial: "4294967296", reader: name, refused: true},
	} {
		env := map[string]string{"SLUIS_YUBIKEY_SERIAL": c.serial, "SLUIS_YUBIKEY_READER": c.reader, "CI": c.ci, "SLUIS_YUBIKEY_HARDWARE_RUN": c.optIn, "GITHUB_EVENT_NAME": c.event}
		got, reader, why := realCardSerial(func(k string) string { return env[k] })
		wantReader := ""
		if c.want != 0 {
			wantReader = c.reader
		}
		if got != c.want || reader != wantReader || (why != "") != c.refused {
			t.Errorf("%+v: serial %d, reader %q, refusal %q", c, got, reader, why)
		}
	}
}
