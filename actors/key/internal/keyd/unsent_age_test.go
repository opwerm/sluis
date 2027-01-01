package keyd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	transportv1alpha1 "atoom.id/transport/gen/atoom/transport/v1alpha1"
	"atoom.id/transport/gen/atoom/transport/v1alpha1/transportv1alpha1connect"
	"connectrpc.com/connect"

	keyv2alpha1 "sluis.id/gen/go/sluis/key/v2alpha1"
	"sluis.id/kits/go/audit"
)

// heldTransport refuses while down, and keeps the facts of declarations that it took.
type heldTransport struct {
	transportv1alpha1connect.TransportServiceClient
	t     *testing.T
	mu    sync.Mutex
	down  bool
	taken []sentFact
	// see is called with the id of every fact of a declaration that is offered, taken or not.
	see func(id string)
}

// sentFact is what a test reads of a record of the withdrawal of keys.
type sentFact struct {
	id      string
	time    int64
	status  int64
	members map[string]any
}

func readFact(t *testing.T, record []byte) (sentFact, bool) {
	t.Helper()
	v, err := audit.ParseJSON(record)
	if err != nil {
		return sentFact{}, false
	}
	root, _ := v.(map[string]any)
	md, _ := root["metadata"].(map[string]any)
	if md["event_code"] != ActionRevoke {
		return sentFact{}, false
	}
	unmapped, _ := root["unmapped"].(map[string]any)
	f := sentFact{}
	f.id, _ = md["uid"].(string)
	f.time, _ = root["time"].(int64)
	f.status, _ = root["status_id"].(int64)
	members, _ := unmapped["sluis"].(map[string]any)
	f.members = maps.Clone(members)
	return f, true
}

// original is the original_id of the fact, and content its other members.
func (f sentFact) original() string {
	s, _ := f.members["original_id"].(string)
	return s
}

func (f sentFact) content() map[string]any {
	m := maps.Clone(f.members)
	delete(m, "original_id")
	delete(m, "lost")
	return m
}

func (h *heldTransport) Emit(_ context.Context, r *connect.Request[transportv1alpha1.EmitRequest]) (*connect.Response[transportv1alpha1.EmitResponse], error) {
	f, is := readFact(h.t, r.Msg.GetMessage().GetPayload())
	h.mu.Lock()
	defer h.mu.Unlock()
	if is && h.see != nil {
		h.see(r.Msg.GetMessage().GetId())
	}
	if h.down {
		return nil, errors.New("spool full")
	}
	if is {
		h.taken = append(h.taken, f)
	}
	return connect.NewResponse(&transportv1alpha1.EmitResponse{}), nil
}

func (h *heldTransport) set(down bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.down = down
}

func (h *heldTransport) facts() []sentFact {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.taken)
}

// ageEnv is a node whose emitter has a clock of its own.
type ageEnv struct {
	e      *testEnv
	n      *node
	tr     *heldTransport
	offset *atomic.Int64
	au     *lostAuditor
}

const days = 24 * time.Hour

func newAgeEnv(t *testing.T, offset time.Duration) *ageEnv {
	t.Helper()
	a := &ageEnv{e: newTestEnv(t, "development"), tr: &heldTransport{t: t}, offset: &atomic.Int64{}}
	a.offset.Store(int64(offset))
	a.e.clock.t.Store(time.Now().Add(offset).UnixNano())
	em, err := audit.New(audit.Config{
		Actor: "key", Boundary: testBoundary, Release: "0.0.0-test", Transport: a.tr,
		Now: func() time.Time { return time.Now().Add(time.Duration(a.offset.Load())) },
	})
	if err != nil {
		t.Fatal(err)
	}
	a.au = &lostAuditor{em}
	a.n = a.e.startedNode(nodeOpts{audit: a.au})
	return a
}

// set moves the clock of the node, which its emitter reads too, and says whether it is synchronised.
func (a *ageEnv) set(offset time.Duration, synced bool) {
	a.offset.Store(int64(offset))
	a.e.clock.t.Store(time.Now().Add(offset).UnixNano())
	a.n.unsynced.Store(!synced)
}

// restart stops the node and starts one on what it left.
func (a *ageEnv) restart() {
	a.n.stop()
	a.n = a.e.startedNode(nodeOpts{audit: a.au, driver: a.n.driver, stateDir: a.n.srv.cfg.StateDir})
}

func (a *ageEnv) file() string { return filepath.Join(a.n.srv.cfg.StateDir, unsentFile) }

// declare takes a declaration, whose answer says whether the transport has its fact.
func (a *ageEnv) declare(t *testing.T, kid string, audited bool) {
	t.Helper()
	res, err := a.n.revoke(append(a.e.declare("compromise", kid), "allow_unknown: true\n"...))
	if err != nil || res.GetAudited() != audited {
		t.Fatalf("Revoke = %v, %v; want audited %t", res, err, audited)
	}
}

// line is the one line of the file, whatever its record is.
func (a *ageEnv) line(t *testing.T) unsentFact {
	t.Helper()
	facts, err := readUnsent(a.file())
	if err != nil || len(facts) != 1 {
		t.Fatalf("kept facts = %d, %v; want one", len(facts), err)
	}
	return facts[0]
}

// kept is the one fact of the file.
func (a *ageEnv) kept(t *testing.T) (unsentFact, sentFact) {
	t.Helper()
	line := a.line(t)
	f, is := readFact(t, line.Record)
	if !is || f.id != line.ID {
		t.Fatalf("the kept record is not the fact of its line: %s", line.Record)
	}
	return line, f
}

// checkRepair holds a repair against the fact that it stands for. It was made between the times from and to.
func checkRepair(t *testing.T, got, was sentFact, original string, from, to time.Time) {
	t.Helper()
	if got.id == was.id || got.original() != original {
		t.Errorf("repair id %s, original_id %q; want a new id and %s", got.id, got.original(), original)
	}
	if got.status != was.status || !reflect.DeepEqual(got.content(), was.content()) {
		t.Errorf("the repair says %d %v, the fact said %d %v", got.status, got.content(), was.status, was.content())
	}
	datedBetween(t, got, from, to)
}

// datedBetween holds the time of a fact, which has milliseconds, against the times around its making.
func datedBetween(t *testing.T, f sentFact, from, to time.Time) {
	t.Helper()
	if f.time < from.UnixMilli() || f.time > to.UnixMilli() {
		t.Errorf("the fact is dated %v, want from %v to %v", time.UnixMilli(f.time), from, to)
	}
}

// A kept fact that the transport first can take more than 13 days after it was made goes out once, as a repair, and the answer
// of a declaration says audited only when the transport took it.
//
// verifies: REQ-KEYS-360, REQ-SEC-034
func TestAKeptFactTooOldToBeSentIsMadeAgainAsARepair(t *testing.T) {
	t.Parallel()
	a := newAgeEnv(t, -14*days)
	a.tr.set(true)
	a.declare(t, kidOf(0), false)
	_, was := a.kept(t)

	a.set(0, true)
	from := time.Now()
	a.declare(t, kidOf(0), false) // delivered again while the transport is down: the repair is made and kept
	to := time.Now()
	_, repair := a.kept(t)
	checkRepair(t, repair, was, was.id, from, to)

	a.tr.set(false)
	a.declare(t, kidOf(0), true)
	mustReload(t, a.n)
	got := a.tr.facts()
	if len(got) != 1 || got[0].id != repair.id {
		t.Fatalf("the transport took %v, want the repair %s once", got, repair.id)
	}
	checkRepair(t, got[0], was, was.id, from, to)
	if hasUnsent(t, a.n.srv.cfg.StateDir) {
		t.Error("the file still holds a fact")
	}
}

// The repair is in the file before it is offered to the transport, so a stop between the two leaves one fact: the node that
// starts again sends the repair that it finds, and makes no second one.
//
// verifies: REQ-KEYS-360
func TestARepairIsKeptBeforeItIsSent(t *testing.T) {
	t.Parallel()
	a := newAgeEnv(t, -14*days)
	a.tr.set(true)
	a.declare(t, kidOf(0), false)
	_, was := a.kept(t)

	var unheld atomic.Int64
	path := a.file()
	a.tr.mu.Lock()
	a.tr.see = func(id string) {
		if facts, err := readUnsent(path); err != nil || len(facts) != 1 || facts[0].ID != id {
			unheld.Add(1)
		}
	}
	a.tr.mu.Unlock()
	a.set(0, true)
	from := time.Now()
	mustReload(t, a.n) // written, and not taken
	to := time.Now()
	_, repair := a.kept(t)
	checkRepair(t, repair, was, was.id, from, to)

	a.restart()
	if _, again := a.kept(t); again.id != repair.id {
		t.Fatalf("after the start the file holds %s, want the repair %s", again.id, repair.id)
	}
	a.tr.set(false)
	mustReload(t, a.n)
	mustReload(t, a.n)
	got := a.tr.facts()
	if len(got) != 1 || got[0].id != repair.id || got[0].original() != was.id {
		t.Fatalf("the transport took %v, want the repair %s once", got, repair.id)
	}
	if n := unheld.Load(); n != 0 {
		t.Errorf("%d messages were offered that the file did not hold", n)
	}
	if hasUnsent(t, a.n.srv.cfg.StateDir) {
		t.Error("the file still holds a fact")
	}
}

// A clock that is behind changes nothing while it stays behind: the message goes on as it was made. Once it is corrected the
// fact is made again, and a repair that grows too old itself is made again with the same original id.
//
// verifies: REQ-KEYS-360
func TestARepairKeepsTheFirstOriginalID(t *testing.T) {
	t.Parallel()
	a := newAgeEnv(t, -30*days)
	a.tr.set(true)
	a.declare(t, kidOf(0), false)
	_, was := a.kept(t)
	mustReload(t, a.n)
	if _, same := a.kept(t); same.id != was.id {
		t.Fatalf("with the clock still behind the file holds %s, want %s", same.id, was.id)
	}

	a.set(-14*days, true) // corrected in part, and still old against the first message
	mustReload(t, a.n)
	_, first := a.kept(t)
	a.set(0, true)
	mustReload(t, a.n)
	_, second := a.kept(t)
	if first.id == was.id || second.id == first.id {
		t.Fatalf("ids %s, %s, %s; want three", was.id, first.id, second.id)
	}
	if first.original() != was.id || second.original() != was.id {
		t.Errorf("original ids %q and %q, want %s", first.original(), second.original(), was.id)
	}
	if !reflect.DeepEqual(second.content(), was.content()) {
		t.Errorf("the second repair says %v, the fact said %v", second.content(), was.content())
	}

	a.tr.set(false)
	mustReload(t, a.n)
	if got := a.tr.facts(); len(got) != 1 || got[0].id != second.id {
		t.Fatalf("the transport took %v, want %s", got, second.id)
	}
}

// oldLine is a line of the file as a release before the repair wrote it, written out here so that a change of the Go type
// does not change what the test reads.
func oldLine(t *testing.T, f unsentFact) string {
	t.Helper()
	quote := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return fmt.Sprintf(`{"id":%s,"record":%s,"names":%s,"document":%s,"source":%s,"written":%s}`+"\n",
		quote(f.ID), quote(f.Record), quote(f.Names), quote(f.Document), quote(f.Source), quote(f.Written))
}

// A file that an earlier release left is sent or made again: a young fact unchanged, an old one as a repair. A record that
// cannot be decoded stays in the file, is said with an alert, and holds nothing else up.
//
// verifies: REQ-KEYS-360
func TestAFileOfAnEarlierReleaseIsSentOrMadeAgain(t *testing.T) {
	log := captureLog(t)
	for _, age := range []time.Duration{-2 * days, -20 * days} {
		a := newAgeEnv(t, age)
		a.tr.set(true)
		a.declare(t, kidOf(0), false)
		kept, was := a.kept(t)
		broken := kept
		broken.ID, broken.Record = audit.NewUUIDv7(time.Now().Add(-20*days)), []byte("not a record")
		a.n.stop()
		a.set(0, true)
		a.tr.set(false)
		text := unsentHeader + "\n" + oldLine(t, broken) + oldLine(t, kept)
		if err := os.WriteFile(a.file(), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		from := time.Now()
		a.restart()
		mustReload(t, a.n)
		to := time.Now()

		got := a.tr.facts()
		if len(got) != 1 {
			t.Fatalf("age %v: the transport took %v, want one", age, got)
		}
		if age > -13*days {
			if got[0].id != was.id || got[0].original() != "" {
				t.Errorf("age %v: took %s (original_id %q), want the message as it was", age, got[0].id, got[0].original())
			}
		} else {
			checkRepair(t, got[0], was, was.id, from, to)
		}
		if left := a.line(t); left.ID != broken.ID || string(left.Record) != string(broken.Record) {
			t.Errorf("age %v: the file holds %s, want the record that cannot be decoded", age, left.ID)
		}
		a.declare(t, kidOf(1), true)
	}
	for _, want := range []string{"alert=audit-fact-repaired", "alert=audit-fact-unsent"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log has no %s", want)
		}
	}
}

// A repair says what the fact said, whatever members the fact has: of keys and recipients, written, pending and unknown.
//
// verifies: REQ-KEYS-360
func TestAFactReadBackFromItsRecordSaysTheSame(t *testing.T) {
	t.Parallel()
	em, err := audit.New(audit.Config{Actor: "key", Boundary: testBoundary, Release: "0.0.0-test", Transport: &heldTransport{t: t}})
	if err != nil {
		t.Fatal(err)
	}
	d := &keyv2alpha1.KeyRevocationDeclaration{Boundary: testBoundary, Reason: "lost-board", Kids: []string{kidOf(0), kidOf(1)}, Recipients: []string{"node-1"}}
	ev := revokeEvent([48]byte{1}, d, tally{written: []string{kidOf(0)}, pending: []string{kidOf(1)}}, tally{already: []string{"node-1"}}, []int{1},
		true, "admin", "node-2", 7)
	ev.Fields["even_if_keys_are_lost"] = true
	ev.Blocking, ev.BestEffort = true, true
	prepare := func(ev Event) ([]byte, sentFact) {
		_, record, err := PrepareFact(context.Background(), em, ev)
		if err != nil {
			t.Fatal(err)
		}
		f, is := readFact(t, record)
		if !is {
			t.Fatalf("not the fact: %s", record)
		}
		return record, f
	}
	record, was := prepare(ev)
	back, err := eventOf(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, again := prepare(back); again.status != was.status || !reflect.DeepEqual(again.members, was.members) {
		t.Errorf("read back it says %d %v, it said %d %v", again.status, again.members, was.status, was.members)
	}
}

// A clock that jumped ahead and is not synchronised changes no kept fact: it goes out as it was made once the clock is right.
//
// verifies: REQ-KEYS-360
func TestAClockThatJumpedAheadLeavesAKeptFactAsItIs(t *testing.T) {
	t.Parallel()
	a := newAgeEnv(t, 0)
	a.tr.set(true)
	a.declare(t, kidOf(0), false)
	kept, was := a.kept(t)

	a.set(20*days, false)
	mustReload(t, a.n)
	if now := a.line(t); now.ID != kept.ID || string(now.Record) != string(kept.Record) {
		t.Fatalf("the file holds %s, want the fact as it was, %s", now.ID, kept.ID)
	}
	a.set(0, true)
	a.tr.set(false)
	mustReload(t, a.n)
	if got := a.tr.facts(); len(got) != 1 || got[0].id != was.id || got[0].original() != "" {
		t.Fatalf("the transport took %v, want %s as it was made", got, was.id)
	}
}

// A repair that was made while a synchronised clock was ahead is made again when the clock is back, with the same original id.
//
// verifies: REQ-KEYS-360
func TestARepairDatedAheadIsMadeAgain(t *testing.T) {
	t.Parallel()
	a := newAgeEnv(t, 0)
	a.tr.set(true)
	a.declare(t, kidOf(0), false)
	_, was := a.kept(t)
	a.set(20*days, true)
	mustReload(t, a.n)
	_, ahead := a.kept(t)
	if ahead.id == was.id || ahead.original() != was.id {
		t.Fatalf("repair %s with original_id %q, want one of %s", ahead.id, ahead.original(), was.id)
	}

	a.set(0, true)
	a.tr.set(false)
	from := time.Now()
	mustReload(t, a.n)
	to := time.Now()
	got := a.tr.facts()
	if len(got) != 1 || got[0].id == ahead.id {
		t.Fatalf("the transport took %v, want one fact made again", got)
	}
	checkRepair(t, got[0], was, was.id, from, to)
}

// A fact that was made while the clock was ahead is made again once it is right. Its id is not earlier than the new one, so
// the repair cannot name it.
//
// verifies: REQ-KEYS-360
func TestAFactDatedAheadIsMadeAgain(t *testing.T) {
	t.Parallel()
	a := newAgeEnv(t, 20*days)
	a.tr.set(true)
	a.declare(t, kidOf(0), false)
	_, was := a.kept(t)

	a.set(0, true)
	a.tr.set(false)
	from := time.Now()
	mustReload(t, a.n)
	to := time.Now()
	got := a.tr.facts()
	if len(got) != 1 || got[0].id == was.id || got[0].original() != "" || !reflect.DeepEqual(got[0].content(), was.content()) {
		t.Fatalf("the transport took %v, want the fact made again with no original_id", got)
	}
	datedBetween(t, got[0], from, to)
}

// Without a synchronised clock a fact that is too old stays as it is, with an alert, and is made again once the clock is.
//
// verifies: REQ-KEYS-360
func TestNoRepairWithoutASynchronisedClock(t *testing.T) {
	log := captureLog(t)
	a := newAgeEnv(t, -14*days)
	a.tr.set(true)
	a.declare(t, kidOf(0), false)
	kept, was := a.kept(t)

	a.set(0, false)
	a.tr.set(false)
	mustReload(t, a.n)
	a.declare(t, kidOf(0), false)
	if now := a.line(t); now.ID != kept.ID || len(a.tr.facts()) != 0 {
		t.Fatalf("the file holds %s and the transport took %v, want the fact kept", now.ID, a.tr.facts())
	}
	if !strings.Contains(log.String(), "alert=audit-fact-unsent") {
		t.Error("the log has no alert")
	}
	a.set(0, true)
	from := time.Now()
	mustReload(t, a.n)
	to := time.Now()
	got := a.tr.facts()
	if len(got) != 1 {
		t.Fatalf("the transport took %v, want the repair", got)
	}
	checkRepair(t, got[0], was, was.id, from, to)
}

// A clock that fell back and is not synchronised gives no kept fact a new id: a declaration that was written in part and is
// delivered again then leaves the fact as it was, and it goes out under the id that it had.
//
// verifies: REQ-KEYS-360
func TestAClockThatFellBackLeavesAKeptFactAsItIs(t *testing.T) {
	t.Parallel()
	a := newAgeEnv(t, 0)
	a.tr.set(true)
	writes := func(fail bool) {
		a.e.store.mu.Lock()
		defer a.e.store.mu.Unlock()
		a.e.store.failWrites = fail
	}
	writes(true)
	_, err := a.n.revoke(append(a.e.declare("compromise", kidOf(0)), "allow_unknown: true\n"...))
	wantRefusal(t, err, connect.CodeUnavailable, reasonPartial)
	kept, was := a.kept(t)

	a.set(-30*days, false)
	writes(false)
	a.declare(t, kidOf(0), false)
	if now := a.line(t); now.ID != kept.ID || string(now.Record) != string(kept.Record) {
		t.Fatalf("the file holds %s, want the fact as it was, %s", now.ID, kept.ID)
	}
	a.set(0, true)
	a.tr.set(false)
	mustReload(t, a.n)
	if got := a.tr.facts(); len(got) != 1 || got[0].id != was.id || got[0].original() != "" {
		t.Fatalf("the transport took %v, want %s as it was made", got, was.id)
	}
}

// A line whose record is a good record of another action is not sent and not dropped.
//
// verifies: REQ-KEYS-360
func TestARecordOfAnotherActionStays(t *testing.T) {
	log := captureLog(t)
	a := newAgeEnv(t, 0)
	a.tr.set(true)
	a.declare(t, kidOf(0), false)
	kept, _ := a.kept(t)
	a.n.stop()
	var err error
	kept.ID, kept.Record, err = a.au.Prepare(context.Background(), Event{
		Action: ActionRevocationRemoved, Failure: true, Reason: reasonRevocationRemoved,
		Fields: map[string]any{"kid": kidOf(0), "reason": "compromise", "node": "node-1", "document_sha384": kept.Document},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.file(), []byte(unsentHeader+"\n"+oldLine(t, kept)), 0o600); err != nil {
		t.Fatal(err)
	}
	a.tr.set(false)
	a.restart()
	mustReload(t, a.n)
	if left := a.line(t); left.ID != kept.ID || string(left.Record) != string(kept.Record) {
		t.Errorf("the file holds %s, want the line as it was", left.ID)
	}
	if !strings.Contains(log.String(), "alert=audit-fact-unsent") {
		t.Error("the log has no alert")
	}
}

// A record whose keys are not the ones of its line is not sent: the line stays, with an alert.
//
// verifies: REQ-KEYS-360
func TestARecordThatIsNotTheOneOfItsLineStays(t *testing.T) {
	log := captureLog(t)
	a := newAgeEnv(t, 0)
	a.tr.set(true)
	a.declare(t, kidOf(0), false)
	kept, _ := a.kept(t)
	a.n.stop()
	kept.Record = []byte(strings.ReplaceAll(string(kept.Record), kidOf(0), kidOf(5)))
	if err := os.WriteFile(a.file(), []byte(unsentHeader+"\n"+oldLine(t, kept)), 0o600); err != nil {
		t.Fatal(err)
	}
	a.tr.set(false)
	a.restart()
	mustReload(t, a.n)
	if got := a.tr.facts(); len(got) != 0 {
		t.Fatalf("the transport took %v", got)
	}
	if left := a.line(t); left.ID != kept.ID || string(left.Record) != string(kept.Record) {
		t.Errorf("the file holds %s, want the line as it was", left.ID)
	}
	if !strings.Contains(log.String(), "alert=audit-fact-unsent") {
		t.Error("the log has no alert")
	}
}
