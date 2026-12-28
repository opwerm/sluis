package resource

import (
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"strings"
	"testing"
	"time"
)

// The claims of a token, one rule at a time, each just inside and just outside.
//
// verifies: REQ-TOKEN-059
func TestTheClaimsOfAToken(t *testing.T) {
	const iss = "https://sluis.example.org"
	now := time.Unix(1_900_000_000, 0)
	at := func(d time.Duration) int64 { return now.Add(d).Unix() }
	for name, tc := range map[string]struct {
		set  map[string]any
		drop []string
		why  Reason
	}{
		"as issued":                  {},
		"unknown claim":              {set: map[string]any{"nonce": "n", "email": "a@example.org"}},
		"another issuer":             {set: map[string]any{"iss": iss + "/"}, why: ReasonIssuer},
		"no issuer":                  {drop: []string{"iss"}, why: ReasonIssuer},
		"aud in a list":              {set: map[string]any{"aud": []string{readID}}, why: ReasonAudience},
		"aud null":                   {set: map[string]any{"aud": nil}, why: ReasonAudience},
		"another audience":           {set: map[string]any{"aud": writeID}, why: ReasonAudience},
		"empty sub":                  {set: map[string]any{"sub": ""}, why: ReasonClaims},
		"no sub":                     {drop: []string{"sub"}, why: ReasonClaims},
		"no jti":                     {drop: []string{"jti"}, why: ReasonClaims},
		"no client_id":               {drop: []string{"client_id"}, why: ReasonClaims},
		"no exp":                     {drop: []string{"exp"}, why: ReasonClaims},
		"no iat":                     {drop: []string{"iat"}, why: ReasonClaims},
		"exp as a string":            {set: map[string]any{"exp": "1900000300"}, why: ReasonClaims},
		"exp beyond a number":        {set: map[string]any{"exp": int64(1) << 53}, why: ReasonClaims},
		"exp a fraction":             {set: map[string]any{"exp": 1900000300.5}, why: ReasonClaims},
		"exp 29s ago":                {set: map[string]any{"exp": at(-29 * time.Second), "iat": at(-time.Minute)}},
		"exp 30s ago":                {set: map[string]any{"exp": at(-30 * time.Second), "iat": at(-time.Minute)}, why: ReasonExpired},
		"iat 30s ahead":              {set: map[string]any{"iat": at(30 * time.Second)}},
		"iat 31s ahead":              {set: map[string]any{"iat": at(31 * time.Second)}, why: ReasonNotYet},
		"nbf 30s ahead":              {set: map[string]any{"nbf": at(30 * time.Second)}},
		"nbf 31s ahead":              {set: map[string]any{"nbf": at(31 * time.Second)}, why: ReasonNotYet},
		"nbf null":                   {set: map[string]any{"nbf": nil}, why: ReasonClaims},
		"one hour":                   {set: map[string]any{"iat": at(0), "exp": at(time.Hour)}},
		"one hour and a second":      {set: map[string]any{"iat": at(0), "exp": at(time.Hour + time.Second)}, why: ReasonLifetime},
		"exp at iat":                 {set: map[string]any{"iat": at(0), "exp": at(0)}, why: ReasonLifetime},
		"sid a number":               {set: map[string]any{"sid": 1}, why: ReasonClaims},
		"agent without sid":          {drop: []string{"sid"}, why: ReasonSession},
		"agent with empty sid":       {set: map[string]any{"sid": ""}, why: ReasonSession},
		"person without sid":         {drop: []string{"sid", "act", "scope"}},
		"groups a string":            {set: map[string]any{"groups": "a"}, why: ReasonClaims},
		"groups null":                {set: map[string]any{"groups": nil}, why: ReasonClaims},
		"amr of numbers":             {set: map[string]any{"amr": []any{1}}, why: ReasonClaims},
		"acr a number":               {set: map[string]any{"acr": 2}, why: ReasonClaims},
		"auth_time a string":         {set: map[string]any{"auth_time": "1"}, why: ReasonClaims},
		"act without scope":          {drop: []string{"scope"}, why: ReasonAct},
		"scope without act":          {drop: []string{"act"}, why: ReasonAct},
		"act null":                   {set: map[string]any{"act": nil}, why: ReasonAct},
		"act a string":               {set: map[string]any{"act": "a"}, why: ReasonAct},
		"act empty":                  {set: map[string]any{"act": map[string]any{}}, why: ReasonAct},
		"act with an empty sub":      {set: map[string]any{"act": map[string]any{"sub": ""}}, why: ReasonAct},
		"act with a second member":   {set: map[string]any{"act": map[string]any{"sub": "a", "iss": "b"}}, why: ReasonAct},
		"act with another member":    {set: map[string]any{"act": map[string]any{"client": "a"}}, why: ReasonAct},
		"scope empty":                {set: map[string]any{"scope": ""}, why: ReasonScopeForm},
		"scope a list":               {set: map[string]any{"scope": []string{scopeRead}}, why: ReasonScopeForm},
		"scope with two spaces":      {set: map[string]any{"scope": "a  b"}, why: ReasonScopeForm},
		"scope ending in a space":    {set: map[string]any{"scope": "a "}, why: ReasonScopeForm},
		"scope upper case":           {set: map[string]any{"scope": "A"}, why: ReasonScopeForm},
		"scope twice":                {set: map[string]any{"scope": "a a"}, why: ReasonScopeForm},
		"scope of 65 bytes":          {set: map[string]any{"scope": strings.Repeat("a", 65)}, why: ReasonScopeForm},
		"seventeen scopes":           {set: map[string]any{"scope": "a b c d e f g h i j k l m n o p q"}, why: ReasonScopeForm},
		"sixteen scopes":             {set: map[string]any{"scope": "a b c d e f g h i j k l m n o p"}},
		"a claim in another case":    {set: map[string]any{"SUB": "x"}, drop: []string{"sub"}, why: ReasonClaims},
		"an act sub in another case": {set: map[string]any{"act": map[string]any{"SUB": "a"}}, why: ReasonAct},
	} {
		c := claimsFor(iss, readID, now)
		maps.Copy(c, tc.set)
		for _, d := range tc.drop {
			delete(c, d)
		}
		if _, why := readClaims([]byte(marshal(t, c)), iss, readID, now); why != tc.why {
			t.Errorf("%s: %q, want %q", name, why, tc.why)
		}
	}
	// A member that stands twice is refused, so that no two readers read two things.
	good := marshal(t, claimsFor(iss, readID, now))
	for name, payload := range map[string]string{
		"aud twice":   strings.Replace(good, `{`, `{"aud":"other",`, 1),
		"act twice":   strings.Replace(good, `"act":{`, `"act":{"sub":"other",`, 1),
		"two objects": good + good,
		"an array":    "[" + good + "]",
		"not UTF-8":   strings.Replace(good, "person-1", "person\xff", 1),
	} {
		if _, why := readClaims([]byte(payload), iss, readID, now); why == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The header of a token, and the signature over it.
//
// verifies: REQ-TOKEN-059
func TestTheHeaderOfAToken(t *testing.T) {
	st := newStub(t)
	clk := newClock()
	why := &reasons{}
	s, err := New(Config{Issuer: st.url(), Endpoints: endpoints(), LoopbackHTTP: true, Refused: why.hook})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.keys.now = clk.now
	payload := marshal(t, claimsFor(st.url(), readID, clk.now()))
	// A token with no kid, or one that is too long, asks the issuer nothing.
	for _, header := range []string{`{"alg":"ES384","typ":"at+jwt"}`, `{"alg":"ES384","typ":"at+jwt","kid":"` + strings.Repeat("k", maxName+1) + `"}`} {
		if _, r := s.verify(t.Context(), s.endpoints[readID], signRaw(t, st.key, header, payload)); r != ReasonKey {
			t.Errorf("%q", r)
		}
	}
	if n := st.count(discoveryPath); n != 0 {
		t.Errorf("a token with no usable kid made %d requests", n)
	}
	good := signRaw(t, st.key, goodHeader, payload)
	for name, tc := range map[string]struct {
		token string
		why   Reason
	}{
		"as issued":      {good, ""},
		"alg none":       {signRaw(t, st.key, `{"alg":"none","kid":"k1","typ":"at+jwt"}`, payload), ReasonAlgorithm},
		"alg HS256":      {signRaw(t, st.key, `{"alg":"HS256","kid":"k1","typ":"at+jwt"}`, payload), ReasonAlgorithm},
		"alg ES256":      {signRaw(t, ecKey(t, elliptic.P256()), `{"alg":"ES256","kid":"k1","typ":"at+jwt"}`, payload), ReasonAlgorithm},
		"no typ":         {signRaw(t, st.key, `{"alg":"ES384","kid":"k1"}`, payload), ReasonType},
		"typ JWT":        {signRaw(t, st.key, `{"alg":"ES384","kid":"k1","typ":"JWT"}`, payload), ReasonType},
		"no kid":         {signRaw(t, st.key, `{"alg":"ES384","typ":"at+jwt"}`, payload), ReasonKey},
		"jwk":            {signRaw(t, st.key, `{"alg":"ES384","kid":"k1","typ":"at+jwt","jwk":{}}`, payload), ReasonForm},
		"jku":            {signRaw(t, st.key, `{"alg":"ES384","kid":"k1","typ":"at+jwt","jku":"https://x.example.org"}`, payload), ReasonForm},
		"x5c":            {signRaw(t, st.key, `{"alg":"ES384","kid":"k1","typ":"at+jwt","x5c":[]}`, payload), ReasonForm},
		"x5u":            {signRaw(t, st.key, `{"alg":"ES384","kid":"k1","typ":"at+jwt","x5u":"x"}`, payload), ReasonForm},
		"crit":           {signRaw(t, st.key, `{"alg":"ES384","kid":"k1","typ":"at+jwt","crit":["a"],"a":1}`, payload), ReasonForm},
		"b64":            {signRaw(t, st.key, `{"alg":"ES384","kid":"k1","typ":"at+jwt","b64":false}`, payload), ReasonForm},
		"alg twice":      {signRaw(t, st.key, `{"alg":"none","alg":"ES384","kid":"k1","typ":"at+jwt"}`, payload), ReasonForm},
		"another key":    {signRaw(t, ecKey(t, elliptic.P384()), goodHeader, payload), ReasonSignature},
		"payload edited": {replacePart(good, 1, base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(payload, "person-1", "person-2", 1)))), ReasonSignature},
		"two parts":      {good[:strings.LastIndex(good, ".")], ReasonForm},
		"four parts":     {good + ".a", ReasonForm},
		"no signature":   {good[:strings.LastIndex(good, ".")+1], ReasonForm},
		"padding":        {good + "=", ReasonForm},
		"a line break":   {good[:10] + "\n" + good[10:], ReasonForm},
		"a JSON form":    {`{"payload":"x","signatures":[]}`, ReasonForm},
		"over the limit": {strings.Repeat("a", maxToken+1), ReasonSize},
	} {
		c, r := s.verify(t.Context(), s.endpoints[readID], tc.token)
		if r != tc.why {
			t.Errorf("%s: %q (%+v), want %q", name, r, c, tc.why)
		}
	}
}

func replacePart(token string, i int, with string) string {
	p := strings.Split(token, ".")
	p[i] = with
	return strings.Join(p, ".")
}

// The verifier is held to the shared vectors: the claim sets that signer accepts for an access token are taken, and
// those it refuses are refused, but for the rules that are only the signer's (a verifier ignores a claim it does not
// know, and reads no grant name).
//
// verifies: REQ-TOKEN-059
func TestSharedVectors(t *testing.T) {
	var claims struct {
		Accepted, Refused []struct {
			Name, Token string
			Claims      json.RawMessage
		}
	}
	readVectors(t, "../../tests/testdata/token/claims-vectors.json", &claims)
	signerOnly := map[string]bool{
		"an access token with a nonce":                 true,
		"an access token with an e-mail address":       true,
		"a claim outside the set (a confirmation key)": true,
	}
	// read holds one claim set with an endpoint that takes it: its own audience, at the time it was issued.
	read := func(raw json.RawMessage) Reason {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		aud, _ := m["aud"].(string)
		iat, _ := m["iat"].(float64)
		_, why := readClaims(raw, "https://sluis.dev.local.test", aud, time.Unix(int64(iat), 0))
		return why
	}
	access := 0
	for _, v := range claims.Accepted {
		if v.Token != "access" {
			continue
		}
		access++
		if why := read(v.Claims); why != "" {
			t.Errorf("accepted %q: %q", v.Name, why)
		}
	}
	for _, v := range claims.Refused {
		if v.Token != "access" || signerOnly[v.Name] {
			continue
		}
		access++
		if why := read(v.Claims); why == "" {
			t.Errorf("refused %q: taken", v.Name)
		}
	}
	if access < 8 {
		t.Fatalf("%d access token vectors were read", access)
	}

	var agent struct {
		Issuer    string
		Claims    map[string]any
		Exchanged map[string]any
		Cases     []struct {
			Name, Scope string
			Lifetime    int64
		}
	}
	readVectors(t, "../../tests/testdata/token/agent-token-vectors.json", &agent)
	now := time.Unix(1_900_000_000, 0)
	for _, tc := range agent.Cases {
		for what, base := range map[string]map[string]any{"the agent's": agent.Claims, "the exchanged": agent.Exchanged} {
			c := maps.Clone(base)
			maps.Copy(c, map[string]any{"sub": "p", "sid": "s", "jti": "j", "iat": now.Unix(), "auth_time": now.Unix(), "exp": now.Unix() + tc.Lifetime})
			if what == "the agent's" {
				c["scope"] = tc.Scope
			}
			aud, _ := c["aud"].(string)
			got, why := readClaims([]byte(marshal(t, c)), agent.Issuer, aud, now)
			if why != "" || got.Agent == "" || len(got.Groups) != 1 {
				t.Errorf("%s, %s token: %q %+v", tc.Name, what, why, got)
			}
			if direct := got.Client == got.Agent; direct != (what == "the agent's") {
				t.Errorf("%s, %s token: client %q agent %q", tc.Name, what, got.Client, got.Agent)
			}
		}
	}
	if len(agent.Cases) == 0 {
		t.Fatal("no agent vectors were read")
	}
}

func readVectors(t *testing.T, file string, into any) {
	t.Helper()
	b, err := os.ReadFile(file) //nolint:gosec // the vector files of the repository
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatal(err)
	}
}

// Whatever the token is, the reader does not panic, and takes only what its signature holds for.
func FuzzReadToken(f *testing.F) {
	key := ecKey(f, elliptic.P384())
	now := time.Unix(1_900_000_000, 0)
	good := signRaw(f, key, goodHeader, marshal(f, claimsFor("https://sluis.example.org", readID, now)))
	f.Add(good)
	f.Add("")
	f.Add("a.b.c")
	f.Add("e30.e30.AA")
	f.Fuzz(func(t *testing.T, raw string) {
		s, why := readToken(raw)
		if why != "" {
			return
		}
		payload, err := s.jws.Verify(&key.PublicKey)
		if err != nil {
			return
		}
		if c, why := readClaims(payload, "https://sluis.example.org", readID, now); why == "" && c.Person == "" {
			t.Error("a caller with no person")
		}
	})
}

// Whatever the claims are, what is taken has a person, a client and an end, and an agent with scopes and a session or
// neither.
func FuzzReadClaims(f *testing.F) {
	now := time.Unix(1_900_000_000, 0)
	f.Add([]byte(marshal(f, claimsFor("https://sluis.example.org", readID, now))))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, payload []byte) {
		c, why := readClaims(payload, "https://sluis.example.org", readID, now)
		if why != "" {
			return
		}
		if c.Person == "" || c.Client == "" || c.Expires.IsZero() || (c.Agent == "") != (len(c.Scopes) == 0) || c.Agent != "" && c.Session == "" {
			t.Errorf("%+v", c)
		}
	})
}

// Whatever the header is, a token is read from it only in the one form, and it is a part of the value.
func FuzzBearer(f *testing.F) {
	for _, s := range []string{"Bearer abc", "bearer a.b.c", "Basic x", "Bearer ", "Bearer a b", "Bearer a,b", "Bearer a==", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, value string) {
		token, why := bearer([]string{value})
		switch {
		case why == "" && (!token68(token) || len(token) > maxToken || len(value) != len("Bearer ")+len(token) || !strings.HasSuffix(value, " "+token)):
			t.Errorf("%q read as %q", value, token)
		case why != "" && token != "":
			t.Errorf("%q refused with a token", value)
		}
		if _, why := bearer([]string{value, value}); why != ReasonHeader {
			t.Errorf("two headers: %q", why)
		}
	})
}
