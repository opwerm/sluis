package main

import (
	"strconv"
	"testing"
)

// realCardSerial decides whether the test against a real card (realcard_test.go) may run here. It returns the serial number of the test
// card, or why the test must not run: a refusal is a failure, and no refusal with serial 0 is a skip, because nobody named a card. With CI
// set the test runs only in a run started by hand (workflow_dispatch) that also sets SLUIS_YUBIKEY_HARDWARE_RUN=1, which
// .github/workflows/hardware.yaml does and no other workflow. This file has no build tag and reaches no card, so ordinary CI holds the rule.
func realCardSerial(getenv func(string) string) (serial uint32, refusal string) {
	text := getenv("SLUIS_YUBIKEY_SERIAL")
	if text == "" {
		return 0, ""
	}
	switch getenv("CI") {
	case "", "false", "0":
	default:
		if getenv("SLUIS_YUBIKEY_HARDWARE_RUN") != "1" || getenv("GITHUB_EVENT_NAME") != "workflow_dispatch" {
			return 0, "CI is set: the test against a real card is started by hand"
		}
	}
	n, err := strconv.ParseUint(text, 10, 32)
	if err != nil || n == 0 {
		return 0, "SLUIS_YUBIKEY_SERIAL is not the serial number of a card"
	}
	return uint32(n), ""
}

func TestTheRealCardIsNamedAndTheRunIsStartedByHand(t *testing.T) {
	for _, c := range []struct {
		serial, ci, optIn, event string
		want                     uint32
		refused                  bool
	}{
		{serial: ""},
		{serial: "", ci: "true", optIn: "1", event: "workflow_dispatch"},
		{serial: "1234567", want: 1234567},
		{serial: "1234567", ci: "false", want: 1234567},
		{serial: "1234567", ci: "0", want: 1234567},
		{serial: "1234567", ci: "true", refused: true},
		{serial: "1234567", ci: "true", optIn: "1", refused: true},
		{serial: "1234567", ci: "true", event: "workflow_dispatch", refused: true},
		{serial: "1234567", ci: "true", optIn: "1", event: "push", refused: true},
		{serial: "1234567", ci: "true", optIn: "1", event: "pull_request", refused: true},
		{serial: "1234567", ci: "true", optIn: "true", event: "workflow_dispatch", refused: true},
		{serial: "1234567", ci: "true", optIn: "1", event: "workflow_dispatch", want: 1234567},
		{serial: "0", refused: true},
		{serial: "any", refused: true},
		{serial: "4294967296", refused: true},
	} {
		env := map[string]string{"SLUIS_YUBIKEY_SERIAL": c.serial, "CI": c.ci, "SLUIS_YUBIKEY_HARDWARE_RUN": c.optIn, "GITHUB_EVENT_NAME": c.event}
		got, why := realCardSerial(func(k string) string { return env[k] })
		if got != c.want || (why != "") != c.refused {
			t.Errorf("%+v: serial %d, refusal %q", c, got, why)
		}
	}
}
