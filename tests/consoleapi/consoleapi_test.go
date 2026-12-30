// Package consoleapi checks the contract between the pages of the console and the actor `console` (ADR 0027, "Before the pages
// exist"): the rules that every method and every answer keeps, whoever adds one.
package consoleapi

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"

	consolev2alpha1 "sluis.id/gen/go/sluis/console/v2alpha1"
)

const policySchema = "../../docs/reference/policy-schema.cedarschema"

// methods calls check with every method of the contract and its annotation.
func methods(t *testing.T, check func(m protoreflect.MethodDescriptor, call *consolev2alpha1.Call)) {
	t.Helper()
	services, n := consolev2alpha1.File_sluis_console_v2alpha1_console_proto.Services(), 0
	for i := range services.Len() {
		ms := services.Get(i).Methods()
		for j := range ms.Len() {
			call, _ := proto.GetExtension(ms.Get(j).Options(), consolev2alpha1.E_Call).(*consolev2alpha1.Call)
			check(ms.Get(j), call)
			n++
		}
	}
	if n == 0 {
		t.Fatal("the contract has no method")
	}
}

// Every method says what it does, and one that ends something names the call that shows it first and takes that one's handle.
func TestEveryCallSaysWhatItDoes(t *testing.T) {
	schema, err := os.ReadFile(policySchema)
	if err != nil {
		t.Fatal(err)
	}
	methods(t, func(m protoreflect.MethodDescriptor, call *consolev2alpha1.Call) {
		name, kind := m.FullName(), call.GetKind()
		service := m.Parent().(protoreflect.ServiceDescriptor)
		own := service.Name() == "OperatorService"
		if own != (kind == consolev2alpha1.CallKind_CALL_KIND_OWN) || own != (len(call.GetActions()) == 0) {
			t.Errorf("%s: the kind %v with the actions %v", name, kind, call.GetActions())
		}
		for _, a := range call.GetActions() {
			if !strings.Contains(string(schema), `"`+a+`"`) {
				t.Errorf("%s: policy has no action %q", name, a)
			}
		}
		switch kind {
		case consolev2alpha1.CallKind_CALL_KIND_UNSPECIFIED:
			t.Errorf("%s has no kind", name)
		case consolev2alpha1.CallKind_CALL_KIND_PREPARE, consolev2alpha1.CallKind_CALL_KIND_CHANGE, consolev2alpha1.CallKind_CALL_KIND_DESTRUCTIVE:
			if !call.GetFresh() {
				t.Errorf("%s needs no sign-in of the last 15 minutes", name)
			}
		default:
			if call.GetFresh() {
				t.Errorf("%s only reads, and asks for a new sign-in", name)
			}
		}

		destructive := kind == consolev2alpha1.CallKind_CALL_KIND_DESTRUCTIVE
		if confirm := strings.HasPrefix(string(m.Name()), "Confirm"); destructive != confirm || destructive != (call.GetPrepare() != "") ||
			destructive != (m.Input().Fields().ByName("handle") != nil) {
			t.Errorf("%s: destructive %v, prepared by %q", name, destructive, call.GetPrepare())
		}
		if !destructive {
			return
		}
		prepare := service.Methods().ByName(protoreflect.Name(call.GetPrepare()))
		if prepare == nil || prepare.Output().Fields().ByName("handle") == nil {
			t.Errorf("%s: %q gives no handle", name, call.GetPrepare())
			return
		}
		if p, _ := proto.GetExtension(prepare.Options(), consolev2alpha1.E_Call).(*consolev2alpha1.Call); p.GetKind() != consolev2alpha1.CallKind_CALL_KIND_PREPARE {
			t.Errorf("%s: %s is %v", name, prepare.Name(), p.GetKind())
		}
	})
}

// Every call is a POST with one answer: a method that says that it has no side effects could be called by GET (Connect), which is
// how a link of another site would reach it.
func TestNoCallIsAGet(t *testing.T) {
	methods(t, func(m protoreflect.MethodDescriptor, _ *consolev2alpha1.Call) {
		if o, _ := m.Options().(*descriptorpb.MethodOptions); o.GetIdempotencyLevel() != descriptorpb.MethodOptions_IDEMPOTENCY_UNKNOWN {
			t.Errorf("%s: %v", m.FullName(), o.GetIdempotencyLevel())
		}
		if m.IsStreamingClient() || m.IsStreamingServer() {
			t.Errorf("%s is a stream", m.FullName())
		}
	})
}

// No answer has a field for a credential, and each reading says when it was made.
func TestAnAnswerHoldsNoCredentialAndHasItsTime(t *testing.T) {
	secret := regexp.MustCompile(`cookie|secret|token$|^sid$|^subject$|credential`)
	seen := map[protoreflect.FullName]bool{}
	var walk func(d protoreflect.MessageDescriptor)
	walk = func(d protoreflect.MessageDescriptor) {
		if seen[d.FullName()] {
			return
		}
		seen[d.FullName()] = true
		for i := range d.Fields().Len() {
			f := d.Fields().Get(i)
			if secret.MatchString(string(f.Name())) {
				t.Errorf("%s", f.FullName())
			}
			if f.Message() != nil {
				walk(f.Message())
			}
		}
	}
	methods(t, func(m protoreflect.MethodDescriptor, call *consolev2alpha1.Call) {
		walk(m.Output())
		if read := call.GetKind() == consolev2alpha1.CallKind_CALL_KIND_READ; read != (m.Output().Fields().ByName("as_of") != nil) {
			t.Errorf("%s: reads %v, and the time of its answer", m.FullName(), read)
		}
	})
}

// What is not known stays apart from "no" and from 0 on its way through JSON, and a refusal has its reason as a word.
func TestUnknownIsNotNothing(t *testing.T) {
	var p consolev2alpha1.Person
	if err := protojson.Unmarshal([]byte(`{"account":"workforce/bob"}`), &p); err != nil {
		t.Fatal(err)
	}
	if p.SignIns != nil || p.Agents != nil || p.GetBlocked() == consolev2alpha1.Blocked_BLOCKED_NO {
		t.Errorf("an answer that says nothing of the sign-ins and the block reads as %v", &p)
	}
	b, err := protojson.Marshal(&consolev2alpha1.Person{SignIns: proto.Uint32(0), Blocked: consolev2alpha1.Blocked_BLOCKED_NO})
	if s := strings.ReplaceAll(string(b), " ", ""); err != nil || !strings.Contains(s, `"signIns":0`) || !strings.Contains(s, `"blocked":"BLOCKED_NO"`) {
		t.Errorf("%s %v", b, err)
	}
	b, err = protojson.Marshal(&consolev2alpha1.Problem{Reason: consolev2alpha1.Reason_REASON_SIGN_IN_AGAIN})
	if err != nil || !strings.Contains(string(b), `"REASON_SIGN_IN_AGAIN"`) {
		t.Errorf("%s %v", b, err)
	}
	// The value 0 of every enumeration is "unknown", so that a field that was forgotten says that.
	enums := consolev2alpha1.File_sluis_console_v2alpha1_console_proto.Enums()
	for i := range enums.Len() {
		if v := enums.Get(i).Values().ByNumber(0); v == nil || !strings.HasSuffix(string(v.Name()), "_UNSPECIFIED") {
			t.Errorf("%s: 0 is %v", enums.Get(i).Name(), v)
		}
	}
}
