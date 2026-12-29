package main

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The verbs of a store rule, as bit positions (the index in this list). The generated tables and the
// hand-written lookups of both kits use the same positions: kits/go/registry/registry.go and kits/rust/sluis-registry/src/lib.rs.
var verbNames = []string{"get", "list", "create", "update", "delete", "apply", "watch", "list_tenants", "restore"}

// selfShift: bit (selfShift + verb position) says that the rule for that verb holds only for ids that start
// with "<actor>/". The low half of a rule is its verbs and the high half these marks.
const selfShift = 16

// restoreActor is the only actor with the verb restore. It is the store binary's own name, which is no caller of store@'s
// sockets (the call graph gives an actor no edge to itself), and store@ refuses the verb on a socket whatever the table
// says (actors/store/src/host.rs). The verb is for the restore command, which runs as store while store@ is stopped.
const restoreActor = "store"

var opNames = []string{"seal", "open", "sign", "mac", "public-key", "wrap", "unwrap", "certify"}

// The uid of an actor instance: uidBase + ordinal + uidBlockStride * uid block (REQ-ISO-072).
const (
	uidBase        = 61000
	uidBlockStride = 1000
	maxOrdinals    = 128
)

// transportCallee is the pseudo-callee of the audit transport (the spool).
const transportCallee = "transport"

type kind struct {
	Name, Segment, Class, Scope, Treatment, Writer string
	SelfScoped, Personal, Exportable, BackedUp     bool
	Watched                                        bool
	// Merge is the merge rule of a backed-up kind (kinds.yaml, `merge_rules`); "" for every other kind.
	Merge              string
	TTLDefault, TTLMax time.Duration
	// LeaseHold marks a lease kind (kinds.yaml, `lease_hold`): how long an ended lease is kept; 0 for every other kind.
	LeaseHold time.Duration
	// TTLDefaultStated: the registry row gives the default as a duration and nothing else ("5m"). A default taken from
	// prose ("human chain 24h absolute; ...") is in TTLDefault for the tables, and the declaration leaves it out.
	TTLDefaultStated bool
	// OwnedBy is the product that owns the kind: "" for sluis, or "audit" (kinds.yaml, `owned_by`).
	OwnedBy string
	Indexes []string
}

type actor struct {
	Name, Family, Language string
	Holder                 bool
	Ports, Calls, Egress   []string
}

type ruleKey struct{ Actor, Segment string }

// keyUse is the key of a key rule: the actor, the scope of the key (boundary or tenant) and its purpose.
type keyUse struct{ Actor, Scope, Purpose string }

type model struct {
	kinds    []kind
	actors   []actor
	store    map[ruleKey]uint32
	keys     map[keyUse]uint8
	callees  map[string][]string // caller -> sorted callees
	callers  map[string][]string // callee -> sorted callers
	uidNames []string
	drivers  map[string]string // driver user -> owner actor
	ttlNotes []string          // kinds whose TTL was taken from prose, for the generated comment
}

var (
	segmentRe  = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	durationRe = regexp.MustCompile(`\b(\d+)(s|m|h|d)\b`)
	ownIDRe    = regexp.MustCompile(`own id`)
)

// segmentOf: the kebab-case of a PascalCase name, by "Address encoding" in docs/reference/store-api.md: a
// hyphen before each capital that follows a lower-case letter or a digit, then lower-cased.
func segmentOf(name string) string {
	var b strings.Builder
	for i, r := range name {
		if i > 0 && r >= 'A' && r <= 'Z' {
			p := name[i-1]
			if (p >= 'a' && p <= 'z') || (p >= '0' && p <= '9') {
				b.WriteByte('-')
			}
		}
		b.WriteRune(r)
	}
	return strings.ToLower(b.String())
}

// ttlInherit: temp kinds whose registry row gives no duration for the maximum because the lifetime is another
// object's. The bound is that kind's maximum. Listed here so a reviewer sees each one.
var ttlInherit = map[string]string{
	// kinds.yaml: ttl {default: "the session's", max: "the session's"}; the upstream session lives as long as the
	// browser session, which a session chain bounds.
	"UpstreamSession": "SessionChain",
}

func parseDuration(s string) (time.Duration, bool, bool) {
	m := durationRe.FindStringSubmatch(s)
	if m == nil {
		return 0, false, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false, false
	}
	unit := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}[m[2]]
	whole := strings.TrimSpace(s) == m[0]
	return time.Duration(n) * unit, true, whole
}

// shortDur writes a duration the way the registry does: 90d, 24h, 10m, 30s.
func shortDur(d time.Duration) string {
	switch {
	case d%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return fmt.Sprintf("%ds", d/time.Second)
}

type expansion struct {
	actors  []string
	self    bool
	outside bool // IaC or pipeline: no actor
}

var contractOf = map[string]string{ //nolint:gosec // contract names, no credentials
	"credential minter": "CredentialMinter",
	"provisioner":       "Provisioner",
	"facts source":      "FactsSource",
	"upstream":          "Upstream",
	"notifier":          "Notifier",
}

type builder struct {
	in        *inputs
	names     []string // the actors of actors.yaml (not the platform pieces)
	nameSet   map[string]bool
	adapters  []string
	contracts map[string][]string
	errs      []error
}

func (b *builder) errorf(format string, a ...any) {
	b.errs = append(b.errs, fmt.Errorf(format, a...))
}

// expand turns one token of `writer`, `readers` or `watched_by` into the actors it names. The macros are the
// ones of docs/architecture/kinds.yaml; tools/checks/rules-page.mjs reads them the same way.
func (b *builder) expand(kindName, tok string) expansion {
	base, qual := tok, ""
	if i := strings.Index(tok, "("); i >= 0 && strings.HasSuffix(strings.TrimSpace(tok), ")") {
		base = strings.TrimSpace(tok[:i])
		qual = strings.TrimSuffix(strings.TrimSpace(tok[i+1:]), ")")
	}
	base = strings.TrimSpace(base)
	plain := strings.TrimSuffix(base, "@")
	switch {
	case b.nameSet[plain]:
		return expansion{actors: []string{plain}}
	case base == "IaC" || base == "pipeline" || strings.HasPrefix(base, "none yet"):
		return expansion{outside: true}
	case base == "every actor":
		return expansion{actors: b.names, self: ownIDRe.MatchString(qual)}
	case base == "self":
		return expansion{actors: b.names, self: true}
	case base == "the actor named in the id":
		if strings.Contains(qual, "adapter") {
			return expansion{actors: b.adapters, self: true}
		}
		return expansion{actors: b.names, self: true}
	case base == "adapter-<vendor>":
		if c, ok := strings.CutPrefix(qual, "as "); ok {
			contract, known := contractOf[c]
			if !known {
				b.errorf("%s: %s: (as %s) names no contract", kindName, tok, c)
				return expansion{outside: true}
			}
			var out []string
			for _, a := range b.adapters {
				if slices.Contains(b.contracts[a], contract) {
					out = append(out, a)
				}
			}
			return expansion{actors: out}
		}
		// an adapter writes and reads ids under its own name only
		return expansion{actors: b.adapters, self: true}
	}
	b.errorf("%s: %q is neither an actor nor a known macro", kindName, tok)
	return expansion{outside: true}
}

func bit(verb string) uint32 {
	return 1 << slices.Index(verbNames, verb)
}

func build(in *inputs) (*model, error) {
	b := &builder{in: in, nameSet: map[string]bool{}, contracts: map[string][]string{}}
	m := &model{store: map[ruleKey]uint32{}, keys: map[keyUse]uint8{}}

	// the actors; the platform pieces follow
	for _, a := range in.actors.Actors {
		b.names = append(b.names, a.Name)
		b.nameSet[a.Name] = true
		b.contracts[a.Name] = a.Contracts
		if strings.HasPrefix(a.Name, "adapter-") {
			b.adapters = append(b.adapters, a.Name)
		}
		m.actors = append(m.actors, actor{a.Name, a.Family, a.Language, a.Holder, a.Ports, a.Calls, a.Egress})
	}
	for _, a := range in.actors.Platform {
		m.actors = append(m.actors, actor{a.Name, "platform", a.Language, a.Holder, a.Ports, a.Calls, a.Egress})
	}
	known := map[string]bool{}
	for _, a := range m.actors {
		if known[a.Name] {
			b.errorf("actor %s is listed twice", a.Name)
		}
		known[a.Name] = true
	}

	b.kinds(m)
	b.checkRestore(m)
	b.keyRules(m)
	b.callGraph(m, known)
	b.uids(m, known)

	if len(b.errs) > 0 {
		return nil, errors.Join(b.errs...)
	}
	return m, nil
}

var (
	classes    = []string{"config", "secret", "durable", "temp"}
	scopes     = []string{"boundary", "boundary+tenant"}
	treatments = []string{"hashed", "sealed", "plain"}
	profiles   = []string{"Fixed", "Operable", "Tenant-adjustable", "-"}
	// mergeRules: how a restore applies the audit facts that are newer than its archive (ADR 0010; REQ-BACKUP-061).
	mergeRules = []string{"union", "tighten", "latest"}
	// owners: the products other than sluis that own a kind of the registry (kinds.yaml, `owned_by`).
	owners = []string{"audit"}
)

func (b *builder) kinds(m *model) {
	segments := map[string]string{}
	type acc struct{ verbs, unscoped uint32 }
	rules := map[ruleKey]*acc{}
	add := func(actorName, segment string, verbs uint32, self bool) {
		k := ruleKey{actorName, segment}
		if rules[k] == nil {
			rules[k] = &acc{}
		}
		r := rules[k]
		r.verbs |= verbs
		if !self {
			r.unscoped |= verbs
		}
	}
	notes := map[string]string{}

	for _, k := range b.in.kinds.Kinds {
		seg := segmentOf(k.Name)
		if !segmentRe.MatchString(seg) {
			b.errorf("%s: segment %q is not a valid address part", k.Name, seg)
		}
		if other, dup := segments[seg]; dup {
			b.errorf("%s and %s share the segment %s", k.Name, other, seg)
		}
		segments[seg] = k.Name
		if !slices.Contains(classes, k.Class) {
			b.errorf("%s: class %q", k.Name, k.Class)
		}
		if !slices.Contains(scopes, k.Scope) {
			b.errorf("%s: scope %q", k.Name, k.Scope)
		}
		if !slices.Contains(treatments, k.Treatment) {
			b.errorf("%s: treatment %q", k.Name, k.Treatment)
		}
		// One profile, or "-" for protocol state.
		if !slices.Contains(profiles, k.Profile) {
			b.errorf("%s: profile %q", k.Name, k.Profile)
		}
		if k.OwnedBy != "" && !slices.Contains(owners, k.OwnedBy) {
			b.errorf("%s: owned_by %q", k.Name, k.OwnedBy)
		}
		// A tenant never appears in config or secret (ADR 0004): those classes are boundary-scoped.
		if (k.Class == "config" || k.Class == "secret") && k.Scope != "boundary" {
			b.errorf("%s: a %s kind has no tenant scope, got %q", k.Name, k.Class, k.Scope)
		}
		row := kind{
			Name: k.Name, Segment: seg, Class: k.Class, Scope: k.Scope, Treatment: k.Treatment,
			Writer:     strings.TrimSpace(strings.TrimSuffix(strings.SplitN(k.Writer, "(", 2)[0], "@")),
			SelfScoped: k.SelfScoped, Personal: k.Personal,
			Exportable: k.Exportable == "yes", BackedUp: k.BackedUp == "yes", Merge: k.Merge,
			Indexes: slices.Clone(k.Indexes),
			OwnedBy: k.OwnedBy,
		}

		// lifetime
		if k.TTL != nil {
			d, dok, dwhole := parseDuration(k.TTL.Default)
			x, xok, xwhole := parseDuration(k.TTL.Max)
			row.TTLDefault, row.TTLMax = d, x
			row.TTLDefaultStated = dok && dwhole
			if dok && !dwhole {
				notes[k.Name] += fmt.Sprintf("default %s taken from %q; ", shortDur(d), k.TTL.Default)
			}
			if xok && !xwhole {
				notes[k.Name] += fmt.Sprintf("max %s taken from %q; ", shortDur(x), k.TTL.Max)
			}
			if k.TTL.Default != "" && !dok {
				notes[k.Name] += fmt.Sprintf("default 0 (the writer must give a TTL): %q; ", k.TTL.Default)
			}
			if k.Class == "temp" && !xok {
				if src, ok := ttlInherit[k.Name]; ok {
					notes[k.Name] += fmt.Sprintf("max taken from the max of %s: %q; ", src, k.TTL.Max)
				} else {
					b.errorf("%s: a temp kind needs a parseable ttl.max, got %q", k.Name, k.TTL.Max)
				}
			}
			if dok && xok && d > x {
				b.errorf("%s: ttl default %s is above its max %s", k.Name, d, x)
			}
		} else if k.Class == "temp" {
			b.errorf("%s: a temp kind needs a ttl", k.Name)
		}

		if k.LeaseHold != "" {
			d, ok, whole := parseDuration(k.LeaseHold)
			if !ok || !whole || k.Class != "temp" || d < row.TTLMax || len(k.Indexes) > 0 {
				b.errorf("%s: lease_hold %q: a duration of at least ttl.max, on a temp kind with no index", k.Name, k.LeaseHold)
			}
			row.LeaseHold = d
		}

		b.checkKind(k)

		// the rules
		w := b.expand(k.Name, k.Writer)
		if w.outside && k.Class != "config" && k.Class != "secret" && !strings.HasPrefix(k.Writer, "none yet") {
			b.errorf("%s: writer %s is outside sluis but the kind is %s", k.Name, k.Writer, k.Class)
		}
		writes := bit("create") | bit("update") | bit("delete") | bit("apply") | bit("get") | bit("list")
		if k.CreateOnly {
			// A kind that only grows (KeyRevocation, ADR 0041): its writer may create and read, and no actor may
			// update, delete or apply, so the rule table says what store@ enforces.
			writes = bit("create") | bit("get") | bit("list")
		}
		for _, a := range w.actors {
			add(a, seg, writes, w.self)
		}
		for _, t := range k.Readers {
			r := b.expand(k.Name, t)
			for _, a := range r.actors {
				add(a, seg, bit("get")|bit("list"), r.self)
			}
		}
		watchers := k.WatchedBy
		if k.Class == "config" {
			watchers = k.Readers
		}
		if k.Exportable == "yes" {
			watchers = append(slices.Clone(watchers), "exporter@")
		}
		for _, t := range watchers {
			r := b.expand(k.Name, t)
			for _, a := range r.actors {
				add(a, seg, bit("watch"), r.self)
				row.Watched = true
			}
		}
		// The backup job reads every backed-up kind as ciphertext, whatever `readers` lists, and in full: it is
		// added whether or not exporter is a reader already, because a reader macro may bind exporter to its own
		// ids only (Switch), which would leave the backup unable to read the kind.
		if k.BackedUp == "yes" {
			add("exporter", seg, bit("get")|bit("list"), false)
			// To read a tenant kind in full the job must know which tenants have items of it. key@ has the verb on
			// DataKeyWrap below, and no other actor has it on any kind.
			if k.Scope == "boundary+tenant" {
				add("exporter", seg, bit("list_tenants"), false)
			}
			// What a backup holds, the restore command writes back. It gets this verb alone: a get or a list of store's
			// would be a new right of an actor that serves.
			add(restoreActor, seg, bit("restore"), false)
		}
		// A recipient added later must get a wrap of every data key, of a tenant that nothing has used since key@
		// started too, so key@ learns which tenants have wraps (ADR 0096). key@ holds every data key already and
		// learns only tenant ids. This kind alone.
		if k.Name == "DataKeyWrap" {
			add("key", seg, bit("list_tenants"), false)
		}

		m.kinds = append(m.kinds, row)
	}

	b.checkLinks()

	for name, src := range ttlInherit {
		var from, to *kind
		for i := range m.kinds {
			switch m.kinds[i].Name {
			case src:
				from = &m.kinds[i]
			case name:
				to = &m.kinds[i]
			}
		}
		if to == nil {
			continue // the kind is gone from the registry; the entry is stale and harmless
		}
		if from == nil || from.TTLMax == 0 {
			b.errorf("ttlInherit: %s cannot take the max of %s", name, src)
			continue
		}
		to.TTLMax = from.TTLMax
	}

	for k, r := range rules {
		bits := r.verbs
		for i := range verbNames {
			if r.verbs&(1<<i) != 0 && r.unscoped&(1<<i) == 0 {
				bits |= 1 << (selfShift + i)
			}
		}
		m.store[k] = bits
	}
	for n, s := range notes {
		m.ttlNotes = append(m.ttlNotes, fmt.Sprintf("%s: %s", n, strings.TrimSuffix(s, "; ")))
	}
	sort.Strings(m.ttlNotes)
}

// checkRestore holds the finished table to where the verb restore may be: it writes an item at a version the caller names,
// so no actor but restoreActor has it, and only on a durable kind that is backed up. It reads the table and not the
// registry, so that no later rule of the generator can give the verb away unseen.
func (b *builder) checkRestore(m *model) {
	kinds := map[string]kind{}
	for _, k := range m.kinds {
		kinds[k.Segment] = k
	}
	var found []ruleKey
	for k, bits := range m.store {
		if bits&bit("restore") != 0 {
			found = append(found, k)
		}
	}
	slices.SortFunc(found, func(x, y ruleKey) int {
		return cmp.Or(strings.Compare(x.Segment, y.Segment), strings.Compare(x.Actor, y.Actor))
	})
	for _, r := range found {
		k := kinds[r.Segment]
		switch {
		case r.Actor != restoreActor:
			b.errorf("%s: %s has restore, which only %s may have", k.Name, r.Actor, restoreActor)
		case k.Class != "durable":
			b.errorf("%s: restore on a %s kind: a restore writes durable kinds only", k.Name, k.Class)
		case !k.BackedUp:
			b.errorf("%s: restore on a kind that is not backed up", k.Name)
		}
	}
}

// cmpKeyUse orders key rules by actor, then scope, then purpose: the order of both generated tables.
func cmpKeyUse(a, b keyUse) int {
	return cmp.Or(strings.Compare(a.Actor, b.Actor), strings.Compare(a.Scope, b.Scope), strings.Compare(a.Purpose, b.Purpose))
}

// keyDecl is one key as keys.yaml declares it: the ops it allows and the actors that use it.
type keyDecl struct {
	ops   map[string]bool
	users []string
}

// The scope of a key: the keys of the key store and the boundary data keys belong to the boundary, the tenant
// data keys to a tenant, the data key of a KV store to the store, which no tenant owns (ADR 0047), and the key of a program
// outside sluis to itself: its name says the program and the key (ADR 0093). The purpose name `data` is the boundary's and a tenant's, with different users (ADR 0006, "Data keys").
const (
	scopeBoundary = "boundary"
	scopeTenant   = "tenant"
	scopeKvStore  = "kv-store"
	scopeProgram  = "program-key"
)

// isKeyUser says whether the actor is one of the users a purpose lists in keys.yaml: by name, by the macro
// `every work actor` or by the macro `adapter-<vendor>`.
func isKeyUser(a actorDoc, users []string) bool {
	for _, u := range users {
		switch u {
		case a.Name:
			return true
		case "every work actor":
			if a.Family == "work" {
				return true
			}
		case "adapter-<vendor>":
			if a.Family == "work" && strings.HasPrefix(a.Name, "adapter-") {
				return true
			}
		}
	}
	return false
}

// keyRules makes the rules of key: for each key purpose an actor lists in actors.yaml, one rule for each scope in
// which keys.yaml names the actor as a user of the purpose. An actor that uses `data` as a tenant purpose has
// no rule on the boundary `data` unless keys.yaml lists it there too.
func (b *builder) keyRules(m *model) {
	decls := map[[2]string]keyDecl{} // (scope, purpose)
	note := func(scope, purpose string, ops, users []string) {
		d := keyDecl{ops: map[string]bool{}, users: users}
		for _, o := range ops {
			d.ops[o] = true
		}
		decls[[2]string{scope, purpose}] = d
	}
	for _, p := range b.in.keys.Purposes {
		note(scopeBoundary, p.Name, p.Ops, p.Users)
	}
	for n, d := range b.in.keys.DataKeys.Tenant {
		note(scopeTenant, n, d.Ops, d.Users)
	}
	for n, d := range b.in.keys.DataKeys.Boundary {
		note(scopeBoundary, n, d.Ops, d.Users)
	}
	for n, d := range b.in.keys.DataKeys.KvStore {
		note(scopeKvStore, n, d.Ops, d.Users)
	}
	for n, d := range b.in.keys.DataKeys.Program {
		note(scopeProgram, n, d.Ops, d.Users)
	}
	users := slices.Concat(b.in.actors.Actors, b.in.actors.Platform, b.in.actors.Externals)
	for _, a := range users {
		for _, kp := range a.KeyPurposes {
			found, used := false, false
			for _, scope := range []string{scopeBoundary, scopeTenant, scopeKvStore, scopeProgram} {
				d, ok := decls[[2]string{scope, kp.Purpose}]
				if !ok {
					continue
				}
				found = true
				if !isKeyUser(a, d.users) {
					continue
				}
				used = true
				var bits uint8
				for _, o := range kp.Ops {
					i := slices.Index(opNames, o)
					switch {
					case i < 0:
						b.errorf("%s: key purpose %s: op %q is unknown", a.Name, kp.Purpose, o)
					case !d.ops[o]:
						b.errorf("%s: key purpose %s: op %q is not an op of the purpose in %s", a.Name, kp.Purpose, o, keysFile)
					default:
						bits |= 1 << i
					}
				}
				m.keys[keyUse{a.Name, scope, kp.Purpose}] |= bits
			}
			switch {
			case !found:
				b.errorf("%s: key purpose %q is not in %s", a.Name, kp.Purpose, keysFile)
			case !used:
				b.errorf("%s: key purpose %q: %s does not list the actor among its users", a.Name, kp.Purpose, keysFile)
			}
		}
	}
}

func (b *builder) callGraph(m *model, known map[string]bool) {
	edges := map[[2]string]bool{}
	for _, a := range m.actors {
		for _, c := range a.Calls {
			if c == "adapter-<vendor>" {
				for _, ad := range b.adapters {
					edges[[2]string{a.Name, ad}] = true
				}
				continue
			}
			if !known[c] {
				b.errorf("%s calls %q, which is no actor", a.Name, c)
				continue
			}
			edges[[2]string{a.Name, c}] = true
		}
		// the ports reach store, key and the audit transport
		if slices.Contains(a.Ports, "data") {
			edges[[2]string{a.Name, "store"}] = true
		}
		if slices.Contains(a.Ports, "keys") {
			edges[[2]string{a.Name, "key"}] = true
		}
		if slices.Contains(a.Ports, "audit-emit") || a.Name == "writer" {
			edges[[2]string{a.Name, transportCallee}] = true
		}
	}
	m.callees = map[string][]string{}
	m.callers = map[string][]string{}
	for e := range edges {
		m.callees[e[0]] = append(m.callees[e[0]], e[1])
		m.callers[e[1]] = append(m.callers[e[1]], e[0])
	}
	for _, s := range m.callees {
		sort.Strings(s)
	}
	for _, s := range m.callers {
		sort.Strings(s)
	}
}

func (b *builder) uids(m *model, known map[string]bool) {
	names := b.in.uids.Names
	if len(names) > maxOrdinals {
		b.errorf("%s: %d names, at most %d", uidsFile, len(names), maxOrdinals)
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			b.errorf("%s: %s is listed twice", uidsFile, n)
		}
		seen[n] = true
	}
	for n := range known {
		if !seen[n] {
			b.errorf("%s: the actor %s has no ordinal; append it to the list", uidsFile, n)
		}
	}
	m.uidNames = slices.Clone(names)

	m.drivers = map[string]string{}
	for _, n := range names {
		rest, ok := strings.CutPrefix(n, "driver-")
		if !ok {
			continue
		}
		owner := ""
		for a := range known {
			if strings.HasPrefix(rest, a+"-") && len(a) > len(owner) {
				owner = a
			}
		}
		if owner == "" {
			b.errorf("%s: %s names no owning actor", uidsFile, n)
			continue
		}
		m.drivers[n] = owner
	}
}

// checkKind holds the rules of one registry row that need no other row (docs/architecture/kinds.yaml, header):
//
//   - a kind has ONE writer: an actor or a macro, or IaC and the pipeline for a config or secret kind, and `self` only
//     with `self_scoped: true` (REQ-DATA-003);
//   - a kind that holds personal data is never plain (REQ-DATA-008, REQ-DATA-012);
//   - a reader and an entry of `watched_by` is an actor or a macro, never IaC, the pipeline or "none yet", and a
//     watcher is a reader (REQ-DATA-009).
func (b *builder) checkKind(k kindDoc) {
	w := strings.TrimSpace(k.Writer)
	switch {
	case w == "":
		b.errorf("%s: a kind has one writer, and this one has none", k.Name)
	case strings.Contains(w, ",") || strings.Contains(w, " and ") || strings.Contains(w, " or "):
		b.errorf("%s: writer %q: a kind has one writer", k.Name, k.Writer)
	}
	if w == "self" && !k.SelfScoped {
		b.errorf("%s: writer self needs self_scoped: true", k.Name)
	}
	if k.SelfScoped && w != "self" {
		b.errorf("%s: self_scoped is for writer self", k.Name)
	}
	if strings.HasPrefix(w, "none yet") && k.Status != "planned" {
		b.errorf("%s: a kind without a writer has status planned", k.Name)
	}
	if k.Personal && k.Treatment == "plain" {
		b.errorf("%s: a personal kind is never plain (treatment follows the data: sealed, or hashed when it is compare-only)", k.Name)
	}
	// Every backed-up kind says how a restore applies the facts that are newer than the archive, and no other kind does
	// (REQ-BACKUP-061). A kind that only grows has nothing to tighten or to replace.
	switch {
	case k.BackedUp == "yes" && k.Merge == "":
		b.errorf("%s: a backed-up kind needs a merge rule, one of %s", k.Name, strings.Join(mergeRules, ", "))
	case k.BackedUp != "yes" && k.Merge != "":
		b.errorf("%s: merge is for a backed-up kind", k.Name)
	case k.Merge != "" && !slices.Contains(mergeRules, k.Merge):
		b.errorf("%s: merge %q is not one of %s", k.Name, k.Merge, strings.Join(mergeRules, ", "))
	case k.CreateOnly && k.Merge != "" && k.Merge != "union":
		b.errorf("%s: a create-only kind only grows, so its merge rule is union", k.Name)
	}
	for _, t := range append(slices.Clone(k.Readers), k.WatchedBy...) {
		if e := b.expand(k.Name, t); e.outside {
			b.errorf("%s: reader %s is not an actor", k.Name, t)
		}
	}
	for _, t := range k.WatchedBy {
		if !slices.Contains(k.Readers, t) {
			b.errorf("%s: watched_by %s is not one of the readers", k.Name, t)
		}
	}
}

// checkLinks: a linked kind exists, and a secret kind is linked to the config kind it serves (REQ-DATA-018).
func (b *builder) checkLinks() {
	byName := map[string]kindDoc{}
	for _, k := range b.in.kinds.Kinds {
		byName[k.Name] = k
	}
	for _, k := range b.in.kinds.Kinds {
		served := false
		for _, l := range k.Links {
			t, ok := byName[l]
			if !ok {
				b.errorf("%s: links %s, which is not a kind", k.Name, l)
				continue
			}
			served = served || t.Class == "config"
		}
		if k.Class == "secret" && !served {
			b.errorf("%s: a secret kind is linked to the config kind it serves", k.Name)
		}
	}
}
