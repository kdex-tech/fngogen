package conformance

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The suite: cases/*.json, one file per fixture, each case a request (or a
// sequence of them) and what the function must answer. See
// docs/conformance.md for the format.

// repoRoot is the repository, resolved before any test changes directory.
var repoRoot = func() string {
	abs, err := filepath.Abs("..")
	if err != nil {
		panic(err)
	}
	return abs
}()

// toolsDirs are the drivers' per-run tool directories, removed after the run.
var toolsDirs []string

// helperEnv makes the test binary, started with it, a helper process instead
// of a test run (see helperProcess).
const helperEnv = "CONFORMANCE_HELPER"

func TestMain(m *testing.M) {
	if mode := os.Getenv(helperEnv); mode != "" {
		helperProcess(mode)
		return
	}
	code := m.Run()
	for _, d := range toolsDirs {
		_ = os.RemoveAll(d)
	}
	os.Exit(code)
}

// helperProcess is the test binary run as a stand-in server for the
// harness's own tests: in mode "listen", it binds PORT on every interface,
// as a generated function does, and answers "helper"; it exits 1, saying
// why, when it cannot bind.
func helperProcess(mode string) {
	if mode != "listen" {
		fmt.Println("unknown helper mode", mode)
		os.Exit(2)
	}
	l, err := net.Listen("tcp", ":"+os.Getenv("PORT"))
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Println(http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "helper")
	})))
	os.Exit(1)
}

// suiteFile is one cases/*.json: the cases run against one fixture.
type suiteFile struct {
	// Fixture is the OpenAPI spec the function is generated from, relative
	// to the repository root.
	Fixture string `json:"fixture"`
	// About says what the fixture's operations are.
	About string `json:"about"`
	Cases []Case `json:"cases"`
	name  string
}

// Case is one conformance case: a request with its token and the answer it
// must get, or Steps, a sequence of them against a server of its own.
type Case struct {
	// ID is unique across the suite.
	ID string `json:"id"`
	// Pins says what behaviour the case pins, and the issue that set it.
	Pins string `json:"pins"`
	// Languages restricts the case to these backends; only for behaviour
	// that is genuinely language-specific, which Why must explain.
	Languages []string `json:"languages,omitempty"`
	Why       string   `json:"why,omitempty"`
	// XFail marks a case a backend is known to fail, with the issue to fix
	// it: its failure is logged, and its passing is an error.
	XFail string `json:"xfail,omitempty"`
	// Server is how the function server runs: cases with the same Server
	// share one process, except a case with Steps, which gets its own.
	Server Profile `json:"server"`
	Step
	Steps []Step `json:"steps,omitempty"`
}

// Profile is the environment of a function server.
type Profile struct {
	// JWKS is the document the host serves at startup (see jwksDocument):
	// primary by default.
	JWKS string `json:"jwks,omitempty"`
	// Env is added to the runtime's environment contract.
	Env map[string]string `json:"env,omitempty"`
}

// Step is one request and its expected answer.
type Step struct {
	// JWKS switches the document the host serves before the request; a step
	// may only switch it.
	JWKS    string  `json:"jwks,omitempty"`
	Token   *Token  `json:"token,omitempty"`
	Request Request `json:"request"`
	Expect  Expect  `json:"expect"`
	// Repeat sends the request this many times concurrently, each with its
	// own token minted from the recipe.
	Repeat int `json:"repeat,omitempty"`
	// Within retries the step until it passes, for this long (a Go
	// duration), for a server that has to catch up with the host.
	Within string `json:"within,omitempty"`
	// JWKSFetchesAtMost bounds the JWKS fetches the step may cause.
	JWKSFetchesAtMost *int32 `json:"jwksFetchesAtMost,omitempty"`
	// JWKSFetchesAtLeast is the JWKS fetches the step must cause, on a step
	// whose point is a refresh (an unknown kid): without it, a server that
	// never refreshes, keeping the keys it has, answers the same.
	JWKSFetchesAtLeast *int32 `json:"jwksFetchesAtLeast,omitempty"`
}

// Request is the HTTP request, without its Authorization header, which the
// step's token sets (Bearer).
type Request struct {
	Method string `json:"method"`
	// Path is sent as written, query and percent-escapes included.
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers,omitempty"`
}

// Expect is the answer. Every answer is also held to the contract of the
// status it carries (see checkContract).
type Expect struct {
	Status int `json:"status"`
	// Identity is what the stub must have been told about the caller.
	Identity *Identity `json:"identity,omitempty"`
	// BodyExcludes are strings the body must not contain.
	BodyExcludes []string `json:"bodyExcludes,omitempty"`
}

// Identity is what a handler reads about its caller: Entitled when a
// non-empty alternative admitted the call, Verified when the presented token
// verified, and then its sub.
type Identity struct {
	Entitled bool `json:"entitled"`
	Verified bool `json:"verified"`
}

func (c *Case) steps() []Step {
	if len(c.Steps) > 0 {
		return c.Steps
	}
	return []Step{c.Step}
}

// loadSuites reads and checks every cases/*.json.
func loadSuites(t *testing.T) []suiteFile {
	t.Helper()
	files, err := filepath.Glob("cases/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no cases/*.json")
	}
	ids := map[string]string{}
	var suites []suiteFile
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		dec := json.NewDecoder(bytes.NewReader(src))
		dec.DisallowUnknownFields()
		var s suiteFile
		if err := dec.Decode(&s); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		s.name = strings.TrimSuffix(filepath.Base(f), ".json")
		if _, err := os.Stat(filepath.Join(repoRoot, s.Fixture)); err != nil {
			t.Fatalf("%s: fixture: %v", f, err)
		}
		if len(s.Cases) == 0 {
			t.Fatalf("%s: no cases", f)
		}
		for _, c := range s.Cases {
			if problem := c.problem(); problem != "" {
				t.Errorf("%s: case %q: %s", f, c.ID, problem)
			}
			if other, dup := ids[c.ID]; dup {
				t.Errorf("%s: case id %q is also in %s", f, c.ID, other)
			}
			ids[c.ID] = f
		}
		suites = append(suites, s)
	}
	if t.Failed() {
		t.FailNow()
	}
	return suites
}

// problem says what is wrong with the case as written, if anything.
func (c *Case) problem() string {
	switch {
	case c.ID == "" || strings.ContainsAny(c.ID, " /"):
		return "an id is required, without spaces or slashes"
	case c.Pins == "":
		return "pins is required"
	case len(c.Languages) > 0 && c.Why == "":
		return "a case limited to some languages must say why"
	case len(c.Steps) > 0 && (c.Request.Method != "" || c.Token != nil || c.JWKS != ""):
		return "a case has either steps or a request, not both"
	case len(c.Steps) == 0 && c.JWKS != "":
		return "only a step can switch the JWKS; set server.jwks"
	case !knownJWKS(c.Server.JWKS):
		return fmt.Sprintf("server.jwks: no JWKS named %q", c.Server.JWKS)
	}
	for i, st := range c.steps() {
		if st.Request.Method == "" && st.JWKS == "" {
			return fmt.Sprintf("step %d has neither a request nor a JWKS switch", i)
		}
		if !knownJWKS(st.JWKS) {
			return fmt.Sprintf("step %d: jwks: no JWKS named %q", i, st.JWKS)
		}
		if st.Request.Method != "" && st.Expect.Status == 0 {
			return fmt.Sprintf("step %d expects no status", i)
		}
		if st.Within != "" {
			if _, err := time.ParseDuration(st.Within); err != nil {
				return fmt.Sprintf("step %d: within: %v", i, err)
			}
		}
		if problem := st.fetchBoundsProblem(); problem != "" {
			return fmt.Sprintf("step %d: %s", i, problem)
		}
	}
	return ""
}

// fetchBoundsProblem says what is wrong with the step's JWKS fetch bounds.
func (st *Step) fetchBoundsProblem() string {
	least, most := st.JWKSFetchesAtLeast, st.JWKSFetchesAtMost
	switch {
	case least == nil && most == nil:
		return ""
	case st.Request.Method == "":
		return "only a request can bound the JWKS fetches it causes"
	case (least != nil && *least < 0) || (most != nil && *most < 0):
		return "a JWKS fetch bound is negative"
	case least != nil && most != nil && *least > *most:
		return "jwksFetchesAtLeast is above jwksFetchesAtMost"
	}
	return ""
}

func (c *Case) runsOn(language string) bool {
	return len(c.Languages) == 0 || slices.Contains(c.Languages, language)
}

// TestConformance runs every case against every driver's backend.
func TestConformance(t *testing.T) {
	suites := loadSuites(t)
	for _, d := range drivers() {
		t.Run(d.Language(), func(t *testing.T) {
			for _, s := range suites {
				t.Run(s.name, func(t *testing.T) {
					t.Parallel()
					runSuite(t, d, s)
				})
			}
		})
	}
}

// runSuite generates the fixture once, then runs its cases, one server
// process per Profile, and one per case with steps.
func runSuite(t *testing.T, d Driver, s suiteFile) {
	var cases []Case
	for _, c := range s.Cases {
		if c.runsOn(d.Language()) {
			cases = append(cases, c)
		} else {
			t.Logf("%s: not for %s: %s", c.ID, d.Language(), c.Why)
		}
	}
	if len(cases) == 0 {
		t.Skipf("no case for %s", d.Language())
	}
	dir := d.Generate(t, filepath.Join(repoRoot, s.Fixture))

	groups := map[string][]Case{}
	var order []string
	for _, c := range cases {
		key := c.ID
		if len(c.Steps) == 0 {
			b, err := json.Marshal(c.Server)
			if err != nil {
				t.Fatal(err)
			}
			key = string(b)
		}
		if _, seen := groups[key]; !seen {
			order = append(order, key)
		}
		groups[key] = append(groups[key], c)
	}
	for _, key := range order {
		group := groups[key]
		t.Run("server "+key, func(t *testing.T) {
			runServer(t, d, dir, group[0].Server, group)
		})
	}
}

// runServer starts the function with the profile, against a JWKS host of
// its own, runs the cases against it, then stops it and checks its log.
func runServer(t *testing.T, d Driver, dir string, p Profile, cases []Case) {
	kr := newKeyring(t)
	host := startJWKSHost(t, kr, p.JWKS)
	env := []string{"AUDIENCE=" + audience, "ISSUER=" + issuer, "JWKS_URL=" + host.URL, "FUNCTION_BASEPATH=" + basePath}
	for _, k := range slices.Sorted(maps.Keys(p.Env)) {
		env = append(env, k+"="+p.Env[k])
	}
	srv, err := d.Start(t, dir, env)
	if err != nil {
		t.Fatal(err)
	}
	// A client of its own, whose idle connections are closed before the
	// server drains: one the server accepted but never read a request from
	// would hold its shutdown for 5 seconds.
	transport := &http.Transport{}
	r := &runner{srv: srv, host: host, kr: kr, client: &http.Client{Timeout: 20 * time.Second, Transport: transport}}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			var failures []string
			for i, st := range c.steps() {
				for _, f := range r.step(t, st) {
					failures = append(failures, fmt.Sprintf("step %d: %s", i, f))
				}
			}
			judge(t, c, failures)
		})
	}
	transport.CloseIdleConnections()
	srv.Stop()
	for _, problem := range logProblems(srv.Output(), r.presented.all()) {
		t.Error(problem)
	}
}

// judge reports a case's failures, or for an xfail case, its passing.
func judge(t *testing.T, c Case, failures []string) {
	t.Helper()
	if c.XFail != "" {
		if len(failures) == 0 {
			t.Errorf("xfail case passed: remove its xfail (%s)", c.XFail)
		} else {
			t.Logf("xfail (%s): %s", c.XFail, strings.Join(failures, "; "))
		}
		return
	}
	for _, f := range failures {
		t.Error(f)
	}
}

// runner runs steps against one server.
type runner struct {
	srv       *Server
	host      *jwksHost
	kr        *keyring
	client    *http.Client
	presented presentedTokens
}

// step runs one step and returns its failures.
func (r *runner) step(t *testing.T, st Step) []string {
	t.Helper()
	if st.JWKS != "" {
		r.host.serve(t, st.JWKS)
	}
	if st.Request.Method == "" {
		return nil
	}
	var deadline time.Time
	if st.Within != "" {
		d, _ := time.ParseDuration(st.Within)
		deadline = time.Now().Add(d)
	}
	before := r.host.fetches.Load()
	var failures []string
	for {
		tokens := make([]string, max(1, st.Repeat))
		if st.Token != nil {
			for i := range tokens {
				tokens[i] = st.Token.mint(t, r.kr)
				r.presented.add(tokens[i])
			}
		}
		results := make([][]string, len(tokens))
		var wg sync.WaitGroup
		for i, token := range tokens {
			wg.Go(func() { results[i] = r.send(st, token) })
		}
		wg.Wait()
		failures = slices.Concat(results...)
		if len(failures) == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st.JWKSFetchesAtMost != nil || st.JWKSFetchesAtLeast != nil {
		// A fetch the request started may land just after its answer.
		time.Sleep(100 * time.Millisecond)
		n := r.host.fetches.Load() - before
		if st.JWKSFetchesAtMost != nil && n > *st.JWKSFetchesAtMost {
			failures = append(failures, fmt.Sprintf("%d JWKS fetches, want at most %d", n, *st.JWKSFetchesAtMost))
		}
		if st.JWKSFetchesAtLeast != nil && n < *st.JWKSFetchesAtLeast {
			failures = append(failures, fmt.Sprintf("%d JWKS fetches, want at least %d", n, *st.JWKSFetchesAtLeast))
		}
	}
	return failures
}

// send makes the step's request once, with token (none when empty), and
// returns how its answer falls short.
func (r *runner) send(st Step, token string) []string {
	req, err := http.NewRequest(st.Request.Method, r.srv.BaseURL+st.Request.Path, nil)
	if err != nil {
		return []string{err.Error()}
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range st.Request.Headers {
		req.Header.Set(k, v)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return []string{err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return []string{err.Error()}
	}
	what := st.Request.Method + " " + st.Request.Path
	if resp.StatusCode != st.Expect.Status {
		return []string{fmt.Sprintf("%s: status %d, want %d (body %s)", what, resp.StatusCode, st.Expect.Status, body)}
	}
	failures := checkContract(resp, body)
	if id := st.Expect.Identity; id != nil {
		wantSub := ""
		if id.Verified {
			wantSub = piiMarker + "sub-alice"
		}
		got := fmt.Sprintf("entitled=%s verified=%s sub=%s", resp.Header.Get("X-Conformance-Entitled"),
			resp.Header.Get("X-Conformance-Verified"), resp.Header.Get("X-Conformance-Sub"))
		if want := fmt.Sprintf("entitled=%v verified=%v sub=%s", id.Entitled, id.Verified, wantSub); got != want {
			failures = append(failures, fmt.Sprintf("the handler was told %s, want %s", got, want))
		}
	}
	for _, s := range st.Expect.BodyExcludes {
		if strings.Contains(string(body), s) {
			failures = append(failures, fmt.Sprintf("the body carries %q: %s", s, body))
		}
	}
	for i := range failures {
		failures[i] = what + ": " + failures[i]
	}
	return failures
}

// denialBodies are the bodies of a security refusal, which
// docs/function-authors.md ("Status codes") fixes: generic, saying nothing of
// why the token was refused.
var denialBodies = map[int]string{
	http.StatusUnauthorized: `{"error_message":"unauthorized"}`,
	http.StatusForbidden:    `{"error_message":"forbidden"}`,
}

// checkContract holds every answer to its status's contract: a 401 or 403
// carries its generic body, a 503 a Retry-After of 1 to 30 seconds (the
// JWKS loader's backoff), and a 2xx comes from the stub.
func checkContract(resp *http.Response, body []byte) []string {
	var failures []string
	switch code := resp.StatusCode; {
	case denialBodies[code] != "":
		var got, want any
		if json.Unmarshal(body, &got) != nil || json.Unmarshal([]byte(denialBodies[code]), &want) != nil || !jsonEqual(got, want) {
			failures = append(failures, fmt.Sprintf("%d body %s, want %s", code, body, denialBodies[code]))
		}
	case code == http.StatusServiceUnavailable:
		ra := resp.Header.Get("Retry-After")
		if n, err := strconv.Atoi(ra); err != nil || n < 1 || n > 30 {
			failures = append(failures, fmt.Sprintf("503 Retry-After %q, want 1 to 30 seconds", ra))
		}
	case code >= 200 && code < 300:
		if resp.Header.Get("X-Conformance-Handler") != "ran" {
			failures = append(failures, fmt.Sprintf("%d without X-Conformance-Handler: ran: the stub did not answer", code))
		}
	}
	return failures
}

func jsonEqual(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// presentedTokens are the tokens sent to one server.
type presentedTokens struct {
	mu     sync.Mutex
	tokens []string
}

func (p *presentedTokens) add(token string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokens = append(p.tokens, token)
}

func (p *presentedTokens) all() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.tokens)
}

// logProblems checks a server's whole output for PII (kdex-tech/fngogen#26,
// #30): no claim value carrying piiMarker, in any of piiForms, and no
// presented token, whole or its claims segment, may appear in it.
func logProblems(out string, tokens []string) []string {
	var problems []string
	for _, line := range strings.Split(out, "\n") {
		lower := strings.ToLower(line)
		for _, f := range piiForms {
			if strings.Contains(line, f.text) || (f.anyCase && strings.Contains(lower, f.text)) {
				problems = append(problems, fmt.Sprintf("the server logged a claim value (%s): %q", f.form, line))
				break
			}
		}
	}
	for _, tok := range tokens {
		segments := strings.Split(tok, ".")
		for _, s := range append([]string{tok}, segments[min(1, len(segments)-1)]) {
			if len(s) >= 16 && strings.Contains(out, s) {
				problems = append(problems, fmt.Sprintf("the server logged a presented token: %q", s))
			}
		}
	}
	return problems
}

// piiForm is one way piiMarker can be written to a log.
type piiForm struct {
	form, text string
	// anyCase matches text in either case (it is lower case), for the hex
	// digits of a JSON escape.
	anyCase bool
}

// piiForms are the forms of piiMarker a log can carry a claim value in: as
// is; JSON-escaped (a \u escape, which a JSON encoder may write for any
// character); and base64, in the standard or URL alphabet, at each of the
// three alignments the marker can take in an encoded claim or token
// segment, keeping only the characters the marker alone decides.
var piiForms = func() []piiForm {
	forms := []piiForm{
		{form: "as is", text: piiMarker},
		{form: "JSON-escaped", text: strings.ReplaceAll(piiMarker, "-", `\u002d`), anyCase: true},
	}
	var escaped strings.Builder
	for _, r := range piiMarker {
		fmt.Fprintf(&escaped, `\u%04x`, r)
	}
	forms = append(forms, piiForm{form: "JSON-escaped", text: escaped.String(), anyCase: true})
	seen := map[string]bool{}
	for pad := range 3 {
		// The marker starts 8*pad bits into a 24-bit group: the characters
		// whose 6 bits all fall inside it are lo to hi.
		lo, hi := (8*pad+5)/6, (8*pad+8*len(piiMarker))/6
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			text := enc.EncodeToString(append(make([]byte, pad), piiMarker...))[lo:hi]
			if !seen[text] {
				seen[text] = true
				forms = append(forms, piiForm{form: fmt.Sprintf("base64, alignment %d", pad), text: text})
			}
		}
	}
	return forms
}()
