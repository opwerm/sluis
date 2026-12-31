package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

// The known answer to Attest is logged once, at INFO; the other refusals stay warnings, each time.
func TestAttestRefusalsAreSaidOnce(t *testing.T) {
	var out bytes.Buffer
	log := journal(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelInfo}))
	refused := func(method, reason string) {
		log.With("caller", "key").WarnContext(context.Background(), "refused", "method", method, "reason", reason)
	}
	for range 3 {
		refused("Attest", "no_attestation")
	}
	for range 2 {
		refused("VerifyAttestation", "no_attestation")
		refused("Sign", "purpose")
	}
	got := out.String()
	count := func(level, method string) int {
		n := 0
		for _, l := range strings.Split(got, "\n") {
			if strings.Contains(l, `"level":"`+level+`"`) && strings.Contains(l, `"method":"`+method+`"`) {
				n++
			}
		}
		return n
	}
	if count("INFO", "Attest") != 1 || count("WARN", "Attest") != 0 || count("WARN", "VerifyAttestation") != 2 || count("WARN", "Sign") != 2 {
		t.Fatalf("journal:\n%s", got)
	}
}
