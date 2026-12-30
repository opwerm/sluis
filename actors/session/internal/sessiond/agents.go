package sessiond

import (
	"context"
	"errors"
	"html"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"

	configv2alpha1 "sluis.id/gen/go/sluis/config/v2alpha1"
	typev2alpha1 "sluis.id/gen/go/sluis/type/v2alpha1"
	"sluis.id/kits/go/store"
)

// The agent sessions of one person (0018 "Agent sessions", 0100): list them and end them. An agent session is a SessionChain
// of the class `agent`, and ending it is revoking the consent that started it, which is written on the chain and nowhere else.
// The redemption of the code of a consent makes such a chain (agent_token.go).
//
// Signing out ends none of them (signout.go, signins.go): only the person, one by one, on the page of their sign-ins, and an
// operator (operator.go), one or all.

const (
	// agentsShown is the most agent sessions a page or a list shows. With sessionsShown sign-ins the sealed list of a page
	// stays below the bound of one form value at entry.
	agentsShown = 50
	// buttonAgent begins the value of a button that ends an agent session; the number of the entry follows.
	buttonAgent = "a"
)

var (
	noteAgentEnded   = pageNote{http.StatusOK, "agent-ended", "That agent session has ended."}
	noteAgentGone    = pageNote{http.StatusOK, "agent-gone", "That agent session had ended already."}
	noteAgentNoEnd   = pageNote{http.StatusServiceUnavailable, "agent-not-ended", "That agent session did not end. Press the button again."}
	noteAgentRefused = pageNote{http.StatusServiceUnavailable, "agent-denied", "That agent session could not be ended. Ask an administrator to end it."}
)

// consentedAt is when the person allowed the agent of a chain.
func consentedAt(c heldChain) time.Time {
	if at := c.rec.GetConsent().GetConsentedAt(); at != nil {
		return at.AsTime()
	}
	return c.rec.GetStartedAt().AsTime()
}

// liveAgents are the agent sessions among the chains that have not reached their end, the newest first.
func liveAgents(chains []heldChain, now time.Time) []heldChain {
	var out []heldChain
	for _, c := range ofClass(chains, chainClassAgent) {
		if now.Before(c.rec.GetEndsAt().AsTime()) {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return consentedAt(out[i]).After(consentedAt(out[j])) })
	return out
}

// allowedScopes are the scopes of a resource that the person allowed: those of the chain without the names of OpenID
// Connect, which no resource can declare.
func allowedScopes(scope string) []string {
	return slices.DeleteFunc(strings.Fields(scope), func(name string) bool {
		switch name {
		case "openid", "profile", "email", "offline_access", "groups":
			return true
		}
		return false
	})
}

// listedAgent is one agent session that a list showed, as it is now: nil when it is gone. reason is why it must not or
// cannot be ended, empty otherwise. The chain is held to the person: the list says which id was shown, and the chain says
// whose it is.
func (s *Service) listedAgent(ctx context.Context, tenant, subject, id string) (*heldChain, string) {
	return s.chainByID(ctx, tenant, subject, id, chainClassAgent)
}

// chainByID is listedAgent for a chain of the class.
func (s *Service) chainByID(ctx context.Context, tenant, subject, id, class string) (*heldChain, string) {
	it, err := s.chains.Get(ctx, tenant, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, ""
	case err != nil:
		_ = unavailable("store", err) // Logged here; the answer is the caller's.
		return nil, reasonIncomplete
	}
	c := it.Value
	if c.GetClass() != class || !equal(c.GetSubject(), subject) {
		return nil, reasonDenied
	}
	return &heldChain{sessionChain: listedChain(it), session: c.GetBrowserSession(), rec: c}, ""
}

// endAgentChains ends the listed agent sessions under the grant, as endChains does for the chains of a sign-in: each end is
// recorded, and the client of each is told if it registered an address for that (ADR 0060).
func (s *Service) endAgentChains(ctx context.Context, tenant string, chains []sessionChain, grant []byte, now time.Time) (int, error) {
	return s.endChainsFor(ctx, tenant, chains, grant, now, reasonConsentRevoked)
}

// endAgents ends every agent session of the person in the tenant. As endEverywhere, it lists again until a whole listing
// finds none, at most endPasses times.
func (s *Service) endAgents(ctx context.Context, tenant, subject string, grant granter, now time.Time) (n int, v *verdict, err error) {
	for range endPasses {
		all, more, err := s.allChainsOf(ctx, tenant, subject)
		if err != nil {
			return n, v, err
		}
		agents := ofClass(all, chainClassAgent)
		if len(agents) == 0 {
			if more {
				return n, v, errNotAll
			}
			return n, v, nil
		}
		for _, c := range agents {
			if err := roomLeft(ctx); err != nil {
				return n, v, err
			}
			got, err := grant(ctx)
			if got != nil {
				v = got
			}
			if err != nil {
				return n, v, err
			}
			m, err := s.endAgentChains(ctx, tenant, []sessionChain{c.sessionChain}, got.grant, now)
			n += m
			if err != nil {
				return n, v, err
			}
		}
	}
	return n, v, errNotAll
}

// endAgent ends one agent session of the person of bs, by their own button.
func (s *Service) endAgent(ctx context.Context, tenant string, bs *browserSession, id string, now time.Time) (*connect.Response[typev2alpha1.HttpReply], error) {
	subject := bs.rec.GetSubject()
	person := personSubject(tenant, subject)
	var client string
	fail := func(note pageNote, reason string, v *verdict) (*connect.Response[typev2alpha1.HttpReply], error) {
		logRefusal(actionSignout, "access_denied", reason, "")
		a := audited{action: actionSignout, tenant: tenant, subject: person, reason: reason, sluis: map[string]any{"agent_sessions_ended": int64(0)}}
		if client != "" {
			a.sluis["agent_client"] = client
		}
		if v != nil {
			a.policy = v.ref()
		}
		if err := s.record(ctx, a); err != nil {
			return nil, err
		}
		return s.sessionListOr(ctx, tenant, bs, note, now), nil
	}
	chain, reason := s.listedAgent(ctx, tenant, subject, id)
	switch {
	case reason != "":
		return fail(noteAgentNoEnd, reason, nil)
	case chain == nil:
		return s.sessionList(ctx, tenant, bs, noteAgentGone, now)
	}
	client = chain.clientID
	state, err := s.stateOf(ctx, tenant, subject)
	if err != nil {
		_ = unavailable("store", err)
		return fail(noteAgentNoEnd, reasonIncomplete, nil)
	}
	chains := []sessionChain{chain.sessionChain}
	v, err := s.keptGrant(tenant, bs, chains, state)(ctx)
	switch {
	case errors.Is(err, errNoGrant):
		return fail(noteAgentRefused, grantReason(state), v)
	case err != nil:
		return fail(noteAgentNoEnd, reasonIncomplete, v)
	}
	n, err := s.endAgentChains(ctx, tenant, chains, v.grant, now)
	if err != nil {
		return fail(noteAgentNoEnd, reasonIncomplete, v)
	}
	if n == 0 {
		return s.sessionList(ctx, tenant, bs, noteAgentGone, now)
	}
	s.emit(ctx, audited{
		action: actionSignout, tenant: tenant, subject: person, policy: v.ref(),
		sluis: map[string]any{"agent_client": client, "agent_sessions_ended": int64(n)},
	})
	return s.sessionList(ctx, tenant, bs, noteAgentEnded, now)
}

// agentView is what the page says of one agent session: names from the declarations of now, each marked when it is not
// declared any more.
type agentView struct {
	client, service                 string
	clientDeclared, serviceDeclared bool
	scopes                          []scopeView
	allowed, used, ends             time.Time
}

type scopeView struct {
	// text is the declared text, or the name of a scope that is not declared.
	text              string
	declared, changes bool
}

// agentViews reads the declarations that the agent sessions name, each client once.
func (s *Service) agentViews(ctx context.Context, agents []heldChain) ([]agentView, error) {
	read := map[string]*configv2alpha1.InstallationClient{}
	client := func(id string) (*configv2alpha1.InstallationClient, error) {
		if cl, ok := read[id]; ok || id == "" {
			return cl, nil
		}
		cl, err := s.opts.Config.Client(ctx, id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			cl = nil
		case err != nil:
			return nil, unavailable("client", err)
		}
		read[id] = cl
		return cl, nil
	}
	out := make([]agentView, 0, len(agents))
	for _, c := range agents {
		v := agentView{
			client: c.clientID, service: c.rec.GetResourceClient(),
			allowed: consentedAt(c), used: c.rec.GetRefreshedAt().AsTime(), ends: c.rec.GetEndsAt().AsTime(),
		}
		cl, err := client(c.clientID)
		if err != nil {
			return nil, err
		}
		if cl != nil {
			v.clientDeclared = true
			if name := cl.GetDisplayName(); name != "" {
				v.client = name
			}
		}
		behind, err := client(c.rec.GetResourceClient())
		if err != nil {
			return nil, err
		}
		var declared []*configv2alpha1.ResourceScope
		for _, r := range behind.GetResources() {
			if r.GetUri() == c.rec.GetResource() {
				v.service, v.serviceDeclared, declared = r.GetDisplayName(), true, r.GetScopes()
				break
			}
		}
		changing := c.rec.GetConsent().GetChangingScopes()
		for _, name := range allowedScopes(c.rec.GetScope()) {
			sc := scopeView{text: name, changes: slices.Contains(changing, name)}
			if i := slices.IndexFunc(declared, func(d *configv2alpha1.ResourceScope) bool { return d.GetName() == name }); i >= 0 {
				// A scope that changes something now is said to, whatever it was when the person allowed it.
				sc.text, sc.declared, sc.changes = declared[i].GetText(), true, sc.changes || declared[i].GetChanges()
			}
			v.scopes = append(v.scopes, sc)
		}
		out = append(out, v)
	}
	return out, nil
}

// notDeclared marks a name that the installation does not declare any more.
const notDeclared = " <em data-sluis-undeclared=\"true\">(no longer declared)</em>"

// writeAgents writes the part of the page about agents. more says that not every agent session is in views.
func writeAgents(b *strings.Builder, views []agentView, more bool) {
	b.WriteString(`<h2>Agents</h2>
<p>An agent is a program that you allowed to act for you. <strong>Signing out does not end an agent</strong>, and neither does "Sign out everywhere". End each one here. It then cannot renew its access; a token that it already holds works until it expires. "Last used" is when it last renewed its access.</p>
`)
	if more {
		b.WriteString(`<p data-sluis-more="agents">Not every agent session is listed. End some to see others.</p>
`)
	}
	if len(views) == 0 {
		if !more {
			b.WriteString(`<p data-sluis-agents="none">No agent acts for you.</p>
`)
		}
		return
	}
	mark := func(declared bool) string {
		if declared {
			return ""
		}
		return notDeclared
	}
	b.WriteString("<ul class=\"cards\">\n")
	for i, v := range views {
		n := strconv.Itoa(i)
		b.WriteString(`<li data-sluis-agent="true" class="card">
<h3 id="agent-` + n + `">` + html.EscapeString(v.client) + mark(v.clientDeclared) + `</h3>
<dl id="agent-facts-` + n + `">
<dt>May use</dt><dd>` + html.EscapeString(v.service) + mark(v.serviceDeclared) + `</dd>
<dt>You allowed it to</dt>
`)
		if len(v.scopes) == 0 {
			b.WriteString("<dd>Nothing</dd>\n")
		}
		for _, sc := range v.scopes {
			b.WriteString(`<dd data-sluis-scope="true">` + html.EscapeString(sc.text) + mark(sc.declared))
			if sc.changes {
				b.WriteString(` <strong data-sluis-changes="true">(changes things)</strong>`)
			}
			b.WriteString("</dd>\n")
		}
		b.WriteString(`<dt>Since</dt><dd>` + timeElement(v.allowed) + `</dd>
<dt>Last used</dt><dd>` + timeElement(v.used) + `</dd>
<dt>Until</dt><dd>` + dayElement(v.ends) + `</dd>
</dl>
<button type="submit" name="end" value="` + buttonAgent + n + `" aria-describedby="agent-` + n + ` agent-facts-` + n + `">End ` + html.EscapeString(v.client) + `, allowed ` + v.allowed.UTC().Format(dateTimeForm) + `</button>
</li>
`)
	}
	b.WriteString("</ul>\n")
}
