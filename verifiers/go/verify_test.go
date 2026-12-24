package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	aipconformance "github.com/opena2a-standards/aip-conformance"
)

// publishedModule is the module path a user types. The README's first command
// is `go run <publishedModule>/verifiers/go@<publishedCommit>`, and the go
// command resolves that package only when go.mod declares this exact path:
// the GitHub repository is opena2a-standards/aip-conformance, so any other
// path makes the published entry point fail with "module declares its path
// as ...".
const publishedModule = "github.com/opena2a-standards/aip-conformance"

// publishedCommit is the commit of main the README's first command names, by
// its full id. The module has no version tag, so a tag such as v0.3.0 is
// answered with "unknown revision". The command does not name @latest
// either: the public module proxy answers @latest and @main on the
// verifiers/go path with the module that lived there before the entry point
// was published, whose go.mod declares another path, and the go command
// stops on that module before it tries the root module (measured 2026-10-18
// through proxy.golang.org). The command with this commit named ran every
// fixture through proxy.golang.org and exited 0 (measured 2026-12-24).
//
// The tests in published_test.go run the command at this commit, so it must
// be in the history of the checkout under test.
const publishedCommit = "bf6c9d636e25883140a5ff3046f490b652cd0f3a"

// publishedVersion is the module version the go command derives from
// publishedCommit in a repository without tags: v0.0.0, the commit's UTC
// time and the first twelve digits of its id. A run of the README's first
// command prints it on its first line, and the README's sample output shows
// that line. The three move together: the README's command, publishedCommit
// and this version.
const publishedVersion = "v0.0.0-20261224215535-bf6c9d636e25"

// fullCommitID matches a full commit id, the only form of revision the
// README's first command may name.
var fullCommitID = regexp.MustCompile(`^[0-9a-f]{40}$`)

// commitVersion matches a version the go command derives from a commit in a
// repository without tags, and captures the commit time and the id digits.
var commitVersion = regexp.MustCompile(`^v0\.0\.0-(\d{14})-([0-9a-f]{12})$`)

// checkoutFixtures is the repository's fixtures/ directory, the set both
// verifiers and CI walk; the test binary runs with verifiers/go as its
// working directory.
var checkoutFixtures = os.DirFS(filepath.Join("..", "..", "fixtures"))

// checkoutFixtureNames returns the sorted basenames of fixtures/*.json.
func checkoutFixtureNames(t *testing.T) []string {
	t.Helper()
	names, err := fs.Glob(checkoutFixtures, "*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(names) == 0 {
		t.Fatal("no *.json files under ../../fixtures")
	}
	sort.Strings(names)
	return names
}

func TestModulePathIsThePublishedImportPath(t *testing.T) {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("debug.ReadBuildInfo returned no build info")
	}
	if bi.Main.Path != publishedModule {
		t.Fatalf("main module path is %q, want %q so that `go run %s/verifiers/go@%s` resolves",
			bi.Main.Path, publishedModule, publishedModule, publishedCommit)
	}
}

// firstBashCommand returns the first line of the first ```bash block in text.
func firstBashCommand(text string) string {
	const fence = "```bash\n"
	i := strings.Index(text, fence)
	if i < 0 {
		return ""
	}
	rest := text[i+len(fence):]
	if j := strings.IndexByte(rest, '\n'); j >= 0 {
		rest = rest[:j]
	}
	return strings.TrimSpace(rest)
}

// readmeCommandProblem returns what is wrong with the first command of the
// README text readme, or "" when it is the published entry point at
// publishedCommit. A command that names a tag, a branch, @latest or an
// abbreviated commit id is a problem: the module has no tag, and only a full
// commit id names one fixed fixture set that the tests can run.
func readmeCommandProblem(readme string) string {
	const prefix = "go run " + publishedModule + "/verifiers/go@"
	got := firstBashCommand(readme)
	rev, ok := strings.CutPrefix(got, prefix)
	if !ok {
		return fmt.Sprintf("the README's first command is %q, want %s<full commit id>", got, prefix)
	}
	if !fullCommitID.MatchString(rev) {
		return fmt.Sprintf("the README's first command names %q, which is not a full commit id (40 lowercase hex digits); the module has no tag to name", rev)
	}
	if rev != publishedCommit {
		return fmt.Sprintf("the README's first command names commit %s, and the tests run commit %s (publishedCommit); move the two together", rev, publishedCommit)
	}
	return ""
}

// readmeSampleProblem returns what is wrong with the sample output in the
// README text readme, or "" when its first line names publishedVersion, the
// version a run of the README's first command reports.
func readmeSampleProblem(readme string) string {
	const marker = " embedded in " + publishedModule + " "
	for _, line := range strings.Split(readme, "\n") {
		if !strings.HasPrefix(line, "fixtures: ") {
			continue
		}
		_, version, ok := strings.Cut(line, marker)
		if !ok {
			continue
		}
		if version != publishedVersion {
			return fmt.Sprintf("the README's sample output names version %q, and the command at commit %s reports %s (publishedVersion); move them together",
				version, publishedCommit, publishedVersion)
		}
		return ""
	}
	return fmt.Sprintf("the README shows no sample output line \"fixtures: N%s%s\"", marker, publishedVersion)
}

// TestReadmeFirstCommandIsThePublishedEntryPoint pins the README's first
// command to the published module path at publishedCommit, a full commit id,
// and the README's sample output to publishedVersion, the version of that
// commit.
func TestReadmeFirstCommandIsThePublishedEntryPoint(t *testing.T) {
	if !fullCommitID.MatchString(publishedCommit) {
		t.Fatalf("publishedCommit %q is not a full commit id", publishedCommit)
	}
	if m := commitVersion.FindStringSubmatch(publishedVersion); m == nil || m[2] != publishedCommit[:12] {
		t.Fatalf("publishedVersion %q is not v0.0.0-<commit time>-%s, the form of version the go command derives from publishedCommit",
			publishedVersion, publishedCommit[:12])
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	if problem := readmeCommandProblem(string(readme)); problem != "" {
		t.Error(problem)
	}
	if problem := readmeSampleProblem(string(readme)); problem != "" {
		t.Error(problem)
	}
}

// TestReadmeSampleOutputMustNameThePublishedVersion feeds readmeSampleProblem
// made-up README texts: only a sample whose first line names publishedVersion
// passes.
func TestReadmeSampleOutputMustNameThePublishedVersion(t *testing.T) {
	const line = "fixtures: 3 embedded in " + publishedModule + " "
	readme := func(first string) string {
		return "# suite\n\n```text\n" + first + "\nsummary: 3 pass, 0 fail (3 fixtures)\n```\n"
	}
	if problem := readmeSampleProblem(readme(line + publishedVersion)); problem != "" {
		t.Errorf("a sample that names publishedVersion is reported: %s", problem)
	}
	for name, first := range map[string]string{
		"tag the module does not have": line + "v0.3.0",
		"version of another commit":    line + "v0.0.0-20260101000000-0123456789ab",
		"full commit id":               line + publishedCommit,
		"version with a suffix":        line + publishedVersion + "+dirty",
		"another module":               "fixtures: 3 embedded in " + publishedModule + "/verifiers/go " + publishedVersion,
		"no version":                   "fixtures: 3 embedded in " + publishedModule,
		"no sample line":               "PASS  fixtures/made-up.json",
	} {
		if readmeSampleProblem(readme(first)) == "" {
			t.Errorf("%s: %q is accepted as the README's sample output", name, first)
		}
	}
}

// TestReadmeCommandMustNameTheFullCommit feeds readmeCommandProblem made-up
// README texts: only the entry point at the full publishedCommit passes.
func TestReadmeCommandMustNameTheFullCommit(t *testing.T) {
	const entry = "go run " + publishedModule + "/verifiers/go@"
	readme := func(command string) string {
		return "# suite\n\nRun it:\n\n```bash\n" + command + "\n```\n\n```bash\ngo run . ../../fixtures\n```\n"
	}
	if problem := readmeCommandProblem(readme(entry + publishedCommit)); problem != "" {
		t.Errorf("the entry point at publishedCommit is reported: %s", problem)
	}
	for name, command := range map[string]string{
		"tag the module does not have": entry + "v0.3.0",
		"latest":                       entry + "latest",
		"branch":                       entry + "main",
		"abbreviated commit id":        entry + publishedCommit[:12],
		"upper-case commit id":         entry + strings.ToUpper(publishedCommit),
		"another full commit id":       entry + strings.Repeat("0123456789", 4),
		"commit id with an argument":   entry + publishedCommit + " ./fixtures",
		"another package":              "go run " + publishedModule + "@" + publishedCommit,
		"checkout form":                "go run ./verifiers/go ./fixtures",
		"no command":                   "",
	} {
		if readmeCommandProblem(readme(command)) == "" {
			t.Errorf("%s: %q is accepted as the README's first command", name, command)
		}
	}
}

func TestEmbeddedFixturesAreTheCheckoutFixtures(t *testing.T) {
	want := checkoutFixtureNames(t)
	entries, err := fs.ReadDir(aipconformance.Fixtures, embeddedFixtureDir)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(entries))
	for _, e := range entries {
		got = append(got, e.Name())
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("embedded fixtures %v, checkout fixtures %v", got, want)
	}
	for _, name := range want {
		disk, err := fs.ReadFile(checkoutFixtures, name)
		if err != nil {
			t.Fatal(err)
		}
		embedded, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/"+name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(disk, embedded) {
			t.Errorf("%s: embedded bytes differ from the checkout", name)
		}
	}
}

func TestNoArgumentsVerifyTheEmbeddedFixtures(t *testing.T) {
	names := checkoutFixtureNames(t)
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d, want 0\nstdout:\n%s\nstderr:\n%s", code, &stdout, &stderr)
	}
	out := stdout.String()
	first, _, _ := strings.Cut(out, "\n")
	wantFirst := fmt.Sprintf("fixtures: %d embedded in %s", len(names), publishedModule)
	if !strings.HasPrefix(first, wantFirst) {
		t.Errorf("first line %q, want prefix %q", first, wantFirst)
	}
	for _, name := range names {
		if !strings.Contains(out, "PASS  "+embeddedFixtureDir+"/"+name+"\n") {
			t.Errorf("no PASS line for embedded %s in:\n%s", name, out)
		}
	}
	summary := fmt.Sprintf("summary: %d pass, 0 fail (%d fixtures)", len(names), len(names))
	if !strings.Contains(out, summary) {
		t.Errorf("missing %q in:\n%s", summary, out)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr not empty:\n%s", &stderr)
	}
}

func TestDirectoryArgumentWalksDiskFixtures(t *testing.T) {
	names := checkoutFixtureNames(t)
	dir := filepath.Join("..", "..", "fixtures")
	var stdout, stderr bytes.Buffer
	if code := run([]string{dir}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d, want 0\nstdout:\n%s\nstderr:\n%s", code, &stdout, &stderr)
	}
	out := stdout.String()
	if strings.HasPrefix(out, "fixtures:") {
		t.Errorf("a run over disk fixtures printed the embedded-set header:\n%s", out)
	}
	for _, name := range names {
		if !strings.Contains(out, "PASS  "+filepath.Join(dir, name)+"\n") {
			t.Errorf("no PASS line for %s in:\n%s", name, out)
		}
	}
	summary := fmt.Sprintf("summary: %d pass, 0 fail (%d fixtures)", len(names), len(names))
	if !strings.Contains(out, summary) {
		t.Errorf("missing %q in:\n%s", summary, out)
	}
}

func TestDirectoryWithoutFixturesExitsTwo(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{t.TempDir()}, &stdout, &stderr); code != 2 {
		t.Fatalf("exit %d, want 2 for a directory without fixtures\nstdout:\n%s", code, &stdout)
	}
	if !strings.Contains(stderr.String(), "no fixtures found") {
		t.Errorf("stderr %q, want it to say no fixtures found", &stderr)
	}
}

func TestFailingFixtureExitsOne(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	// The valid transcript is ACCEPTed; pinning REJECT as its expectation
	// makes the observed verdict contradict the fixture.
	flipped := strings.Replace(string(raw), `"verifyResult": "ACCEPT"`, `"verifyResult": "REJECT"`, 1)
	if flipped == string(raw) {
		t.Fatal("the valid fixture declares no ACCEPT expectation to flip")
	}
	path := filepath.Join(t.TempDir(), "flipped.json")
	if err := os.WriteFile(path, []byte(flipped), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{path}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1 for a failing fixture\nstdout:\n%s", code, &stdout)
	}
	out := stdout.String()
	if !strings.Contains(out, "FAIL  "+path+"\n") {
		t.Errorf("no FAIL line for %s in:\n%s", path, out)
	}
	if !strings.Contains(out, "summary: 0 pass, 1 fail (1 fixtures)") {
		t.Errorf("missing failing summary in:\n%s", out)
	}
}

// memberText returns the one member name written in doc, as text: its quoted
// name, ": " and its value as written.
func memberText(t *testing.T, doc, name string) string {
	t.Helper()
	key := strconv.Quote(name) + ": "
	if n := strings.Count(doc, key); n != 1 {
		t.Fatalf("the fixture writes %s %d times, want once", key, n)
	}
	start := strings.Index(doc, key)
	dec := json.NewDecoder(strings.NewReader(doc[start+len(key):]))
	var value json.RawMessage
	if err := dec.Decode(&value); err != nil {
		t.Fatal(err)
	}
	return doc[start : start+len(key)+int(dec.InputOffset())]
}

// appendMember returns doc with member written as text after the last member
// of its top-level object.
func appendMember(t *testing.T, doc, member string) string {
	t.Helper()
	body, ok := strings.CutSuffix(doc, "\n}\n")
	if !ok {
		t.Fatal("the fixture does not end with the } of its top-level object")
	}
	return body + ",\n  " + member + "\n}\n"
}

// TestRepeatedWrapperMemberIsALoadError: a fixture that writes one member
// name twice in a JSON object outside challengeResponse fails to load,
// whatever the two copies hold, and counts as a fail with no verdict. The
// cases are built from the replay fixture, whose REJECT [NONCE_REPLAY] rests
// on verifierState.seenNonces. A member spelled in another case is another
// name: it repeats nothing and is not read as the member, so the verdict
// stays, as it does for the shipped fixture. ../python/test_verify.py builds
// the same cases and expects the same lines.
func TestRepeatedWrapperMemberIsALoadError(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-replay.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	state := memberText(t, doc, "verifierState")
	seen := memberText(t, doc, "seenNonces")
	var members map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimPrefix(state, `"verifierState": `)), &members); err != nil {
		t.Fatal(err)
	}
	delete(members, "seenNonces")
	withoutSeen, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}

	repeats := []struct{ name, doc, member string }{
		{"verifierState twice, the later copy without seenNonces", appendMember(t, doc, `"verifierState": `+string(withoutSeen)), "verifierState"},
		{"verifierState twice, both copies the same", appendMember(t, doc, state), "verifierState"},
		{"seenNonces twice in one verifierState", strings.Replace(doc, seen, seen+",\n    "+seen, 1), "verifierState.seenNonces"},
		{"the empty name twice in the top-level object", appendMember(t, appendMember(t, doc, `"": 1`), `"": 2`), ""},
		{"two unpaired surrogate escapes, each decoded to U+FFFD", appendMember(t, appendMember(t, doc, `"\ud800": 1`), `"\udbff": 2`), string(unicode.ReplacementChar)},
		// Nested past the Python interpreter's default recursion limit of
		// 1000, which the Python verifier's walk does not recurse into.
		{"a repeat nested 1100 arrays deep", appendMember(t, doc, `"note": `+strings.Repeat("[", 1100)+`{"a": 1, "a": 2}`+strings.Repeat("]", 1100)), "note" + strings.Repeat("[0]", 1100) + ".a"},
	}
	for _, tc := range repeats {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixture.json")
			if err := os.WriteFile(path, []byte(tc.doc), 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := run([]string{path}, &stdout, &stderr)
			want := "FAIL  " + path + "\n       parse error: " + strconv.QuoteToASCII(tc.member) + ": duplicate member name\n\nsummary: 0 pass, 1 fail (1 fixtures)\n"
			if code != 1 || stdout.String() != want || stderr.Len() != 0 {
				t.Errorf("exit %d, stdout:\n%s\nstderr:\n%s\nwant exit 1, stdout:\n%s", code, &stdout, &stderr, want)
			}
		})
	}

	verdicts := []struct{ name, doc string }{
		{"VerifierState after verifierState", appendMember(t, doc, `"VerifierState": {"seenNonces": []}`)},
		{"the shipped fixture", ""},
	}
	for _, tc := range verdicts {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join("..", "..", "fixtures", "challenge-response-replay.json")
			if tc.doc != "" {
				path = filepath.Join(t.TempDir(), "fixture.json")
				if err := os.WriteFile(path, []byte(tc.doc), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var stdout, stderr bytes.Buffer
			code := run([]string{path}, &stdout, &stderr)
			want := "PASS  " + path + "\n       expected: REJECT [NONCE_REPLAY]\n       observed: REJECT[NONCE_REPLAY: challenge.nonce was already seen by the verifier]\n\nsummary: 1 pass, 0 fail (1 fixtures)\n"
			if code != 0 || stdout.String() != want || stderr.Len() != 0 {
				t.Errorf("exit %d, stdout:\n%s\nstderr:\n%s\nwant exit 0, stdout:\n%s", code, &stdout, &stderr, want)
			}
		})
	}
}

// TestRepeatedMemberWalkAllocatesInProportionToTheDocument: the repeated-member
// walk writes out a whole path only for the member it returns, and allocates
// at most 256 bytes per document byte over the replay fixture with one more
// top-level member holding 9,999 nested empty arrays, or 9,999 nested arrays
// around 1,000,000 zeros. With the top-level object that is 10,000 levels;
// json.Valid rejects a document nested deeper, and parseFixture walks only a
// document json.Valid accepts. ../python/test_verify.py bounds the Python
// walk over the same nested arrays.
func TestRepeatedMemberWalkAllocatesInProportionToTheDocument(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-replay.json")
	if err != nil {
		t.Fatal(err)
	}
	const depth = 9999
	cases := []struct{ name, extra string }{
		{"9,999 nested empty arrays", strings.Repeat("[", depth) + strings.Repeat("]", depth)},
		{"9,999 nested arrays around 1,000,000 zeros", strings.Repeat("[", depth) + strings.Repeat("0,", 999999) + "0" + strings.Repeat("]", depth)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := []byte(appendMember(t, string(raw), `"extra": `+tc.extra))
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			member, found := repeatedMember("", doc, protocolMessages)
			runtime.ReadMemStats(&after)
			if found {
				t.Fatalf("repeatedMember returned %q, want no repeated member", member)
			}
			// When this bound was set the walk allocated about 60 bytes per
			// document byte in each case (go1.26.3), and a walk that writes
			// out the path of every value allocated over 6,900.
			allocated := after.TotalAlloc - before.TotalAlloc
			if limit := uint64(256 * len(doc)); allocated > limit {
				t.Errorf("the walk allocated %d bytes over a %d-byte document, want at most %d (256 per byte)", allocated, len(doc), limit)
			}
		})
	}
}

// TestShortOrMissingBoundKeyFailsItsFixtureAndTheRunGoesOn: when an
// agentBindings entry has no publicKeyHex or a null one, or the entry for
// challenge.agentDid holds a string shorter than 16 characters that is not
// the response key, the fixture prints one FAIL block, and the run goes on to
// the next fixture and prints the summary line. A missing or null
// publicKeyHex is a fixture error naming the member before any check runs,
// in an entry for another agentDid and under a signature that does not
// verify too; a short string is quoted whole in the REJECT [UNTRUSTED_KEY]
// reason when check 2 reads it. The cases are built from the valid fixture,
// and each runs before a copy of it, whose PASS block follows unchanged. The
// checks do not read an entry for another agentDid, or any entry when a
// response echo differs from the challenge or the signature does not verify,
// so a short string there keeps the verdict.
// ../python/verify.py prints the same lines for copies edited the same way.
func TestShortOrMissingBoundKeyFailsItsFixtureAndTheRunGoesOn(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	bindings := memberText(t, doc, "agentBindings")
	var entries []map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(bindings, `"agentBindings": `)), &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("the valid fixture writes %d agentBindings entries, want 1", len(entries))
	}
	agent, _ := entries[0]["agentDid"].(string)
	// The valid fixture binds the response key, so the reason's "got" prefix
	// is the bound key's.
	key, _ := entries[0]["publicKeyHex"].(string)
	if len(key) < 16 {
		t.Fatalf("the valid fixture's bound key %q is shorter than 16 characters", key)
	}

	// withBindings returns doc with agentBindings holding the entries edit
	// returns, given a copy of the bound entry and a copy for another agentDid.
	withBindings := func(edit func(bound, other map[string]any) []map[string]any) string {
		t.Helper()
		other := maps.Clone(entries[0])
		other["agentDid"] = "did:opena2a:agent:not_bound"
		edited, err := json.Marshal(edit(maps.Clone(entries[0]), other))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Replace(doc, bindings, `"agentBindings": `+string(edited), 1)
	}
	withKey := func(value any) string {
		return withBindings(func(bound, _ map[string]any) []map[string]any {
			bound["publicKeyHex"] = value
			return []map[string]any{bound}
		})
	}
	withoutKey := func(bound, _ map[string]any) []map[string]any {
		delete(bound, "publicKeyHex")
		return []map[string]any{bound}
	}
	withShortKey := func(bound, _ map[string]any) []map[string]any {
		bound["publicKeyHex"] = "abc"
		return []map[string]any{bound}
	}
	replaced := func(text, from, to string) string {
		t.Helper()
		if !strings.Contains(text, from) {
			t.Fatalf("the fixture does not write %s", from)
		}
		return strings.Replace(text, from, to, 1)
	}
	// The challenge comes before the response in the fixture, so the first
	// issuedAt is the signed one and the second is the response's echo of it.
	// A later first issuedAt alone is an echo that differs; a later issuedAt
	// in both keeps the echo and is a signature that does not verify.
	later := func(text string) string {
		return replaced(text, `"issuedAt": "2026-05-27T23:58:00Z"`, `"issuedAt": "2026-05-27T23:59:00Z"`)
	}
	signatureInvalid := func(text string) string {
		return replaced(text, `"verifyResult": "ACCEPT"`, `"verifyResult": "REJECT", "rejectCategory": "SIGNATURE_INVALID"`)
	}
	echoDiffers := signatureInvalid(later(withBindings(withShortKey)))
	badSignature := signatureInvalid(later(later(withBindings(withShortKey))))
	badSignatureNoKey := signatureInvalid(later(later(withBindings(withoutKey))))
	mismatch := func(quoted string) string {
		return "       expected: ACCEPT\n" +
			"       observed: REJECT[UNTRUSTED_KEY: response.publicKey does not match bound key for agentDid \"" + agent +
			"\" (got \"" + key[:16] + "\"..., bound is \"" + quoted + "\"...)]\n"
	}

	dir := t.TempDir()
	write := func(t *testing.T, name, text string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// valid.json sorts after fixture.json, so each case runs before it.
	valid := write(t, "valid.json", doc)
	var stdout, stderr bytes.Buffer
	alone := "\nsummary: 1 pass, 0 fail (1 fixtures)\n"
	if code := run([]string{valid}, &stdout, &stderr); code != 0 || !strings.HasPrefix(stdout.String(), "PASS  "+valid+"\n") || !strings.HasSuffix(stdout.String(), alone) {
		t.Fatalf("the valid copy alone: exit %d, stdout:\n%s\nstderr:\n%s", code, &stdout, &stderr)
	}
	validBlock := strings.TrimSuffix(stdout.String(), alone)

	cases := []struct {
		name, doc string
		keeps     bool   // the case keeps its verdict and passes
		lines     string // the case's block after its PASS or FAIL line
	}{
		{"the bound entry with no publicKeyHex", withBindings(withoutKey), false,
			"       fixture error: verifierState.agentBindings[0].publicKeyHex: missing\n"},
		{"the bound entry's publicKeyHex null", withKey(nil), false,
			"       fixture error: verifierState.agentBindings[0].publicKeyHex: null, not a string\n"},
		{"the bound entry second, with no publicKeyHex", withBindings(func(bound, other map[string]any) []map[string]any {
			delete(bound, "publicKeyHex")
			return []map[string]any{other, bound}
		}), false, "       fixture error: verifierState.agentBindings[1].publicKeyHex: missing\n"},
		{"the bound entry's publicKeyHex abc", withKey("abc"), false, mismatch("abc")},
		{"the bound entry's publicKeyHex empty", withKey(""), false, mismatch("")},
		{"an entry for another agentDid with no publicKeyHex", withBindings(func(bound, other map[string]any) []map[string]any {
			delete(other, "publicKeyHex")
			return []map[string]any{other, bound}
		}), false, "       fixture error: verifierState.agentBindings[0].publicKeyHex: missing\n"},
		{"an entry for another agentDid with publicKeyHex abc", withBindings(func(bound, other map[string]any) []map[string]any {
			other["publicKeyHex"] = "abc"
			return []map[string]any{other, bound}
		}), true, strings.TrimPrefix(validBlock, "PASS  "+valid+"\n")},
		{"a signature that does not verify, with no publicKeyHex", badSignatureNoKey, false,
			"       fixture error: verifierState.agentBindings[0].publicKeyHex: missing\n"},
		{"a signature that does not verify, with publicKeyHex abc", badSignature, true,
			"       expected: REJECT [SIGNATURE_INVALID]\n" +
				"       observed: REJECT[SIGNATURE_INVALID: Ed25519 signature did not verify against the canonical 5-field payload]\n"},
		{"a response echo that differs, with publicKeyHex abc", echoDiffers, true,
			"       expected: REJECT [SIGNATURE_INVALID]\n" +
				"       observed: REJECT[SIGNATURE_INVALID: response.issuedAt \"2026-05-27T23:58:00Z\" does not match challenge.issuedAt \"2026-05-27T23:59:00Z\"]\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := write(t, "fixture.json", tc.doc)
			gate, summary, wantCode := "FAIL", "summary: 1 pass, 1 fail (2 fixtures)", 1
			if tc.keeps {
				gate, summary, wantCode = "PASS", "summary: 2 pass, 0 fail (2 fixtures)", 0
			}
			var stdout, stderr bytes.Buffer
			code := run([]string{path, valid}, &stdout, &stderr)
			want := gate + "  " + path + "\n" + tc.lines + validBlock + "\n" + summary + "\n"
			if code != wantCode || stdout.String() != want || stderr.Len() != 0 {
				t.Errorf("exit %d, stdout:\n%s\nstderr:\n%s\nwant exit %d, stdout:\n%s", code, &stdout, &stderr, wantCode, want)
			}
		})
	}
}

// TestVerifierStateArrayOfAnotherTypeIsAFixtureError: a verifierState
// agentBindings or seenNonces that holds 0, false, "" or {} fails its fixture
// with a fixture error naming the member and the value's JSON type, before
// any check runs: under a signature that does not verify, and in a
// trustScoreComposition fixture, too. The cases are built from the replay
// fixture, whose REJECT [NONCE_REPLAY] rests on both members.
// ../python/test_verify.py builds the same cases and expects the same lines.
func TestVerifierStateArrayOfAnotherTypeIsAFixtureError(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/"+name)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	replay := read("challenge-response-replay.json")
	replaced := func(text, from, to string) string {
		t.Helper()
		if !strings.Contains(text, from) {
			t.Fatalf("the fixture does not write %s", from)
		}
		return strings.Replace(text, from, to, 1)
	}
	// The challenge comes before the response in the fixture, so the first
	// issuedAt is the signed one.
	badSignature := replaced(replaced(replay,
		`"issuedAt": "2026-05-27T23:59:00Z"`, `"issuedAt": "2026-05-27T23:58:00Z"`),
		`"rejectCategory": "NONCE_REPLAY"`, `"rejectCategory": "SIGNATURE_INVALID"`)

	type testCase struct{ name, doc, line string }
	var cases []testCase
	for _, member := range []string{"agentBindings", "seenNonces"} {
		for _, v := range []struct{ value, kind string }{
			{"0", "a number"}, {"false", "a boolean"}, {`""`, "a string"}, {"{}", "an object"},
		} {
			cases = append(cases, testCase{
				member + " " + v.value,
				replaced(replay, memberText(t, replay, member), strconv.Quote(member)+": "+v.value),
				"fixture error: verifierState." + member + ": " + v.kind + ", not an array",
			})
		}
	}
	cases = append(cases,
		testCase{"seenNonces 0 under a signature that does not verify",
			replaced(badSignature, memberText(t, badSignature, "seenNonces"), `"seenNonces": 0`),
			"fixture error: verifierState.seenNonces: a number, not an array"},
		testCase{"agentBindings and seenNonces both 0",
			replaced(replaced(replay, memberText(t, replay, "seenNonces"), `"seenNonces": 0`),
				memberText(t, replay, "agentBindings"), `"agentBindings": 0`),
			"fixture error: verifierState.agentBindings: a number, not an array"},
		testCase{"seenNonces {} in a trustScoreComposition fixture",
			appendMember(t, read("trust-score-measured-six-factors-capped.json"), `"verifierState": {"seenNonces": {}}`),
			"fixture error: verifierState.seenNonces: an object, not an array"},
	)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixture.json")
			if err := os.WriteFile(path, []byte(tc.doc), 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := run([]string{path}, &stdout, &stderr)
			want := "FAIL  " + path + "\n       " + tc.line + "\n\nsummary: 0 pass, 1 fail (1 fixtures)\n"
			if code != 1 || stdout.String() != want || stderr.Len() != 0 {
				t.Errorf("exit %d, stdout:\n%s\nstderr:\n%s\nwant exit 1, stdout:\n%s", code, &stdout, &stderr, want)
			}
		})
	}
}

// TestUnreadableClockFailsItsFixtureAndTheRunGoesOn: a verifierState whose
// clockRfc3339 is missing, null, or a string the verifier does not read as
// a date-time is a fixture error naming the member, the line the Python
// verifier prints for the same file. The cases are built from the valid
// fixture, and each runs before a copy of it, whose PASS block follows
// unchanged. A missing or null clockRfc3339 fails the fixture before any check runs,
// under a signature that does not verify too; the checks read the string
// only after the signature verifies, so a string the verifier does not read
// keeps the verdict under a signature that does not verify.
func TestUnreadableClockFailsItsFixtureAndTheRunGoesOn(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	clock := memberText(t, doc, "clockRfc3339")
	withClock := func(member string) string { return strings.Replace(doc, clock, member, 1) }
	// The member and the line break and indentation after it.
	withoutClock := strings.Replace(doc, clock+",\n    ", "", 1)
	if withoutClock == doc {
		t.Fatal("the valid fixture does not write clockRfc3339 before another verifierState member")
	}
	// A later issuedAt in the challenge body and in the response's echo of it
	// keeps the echo and is a signature that does not verify.
	badSignature := func(text string) string {
		return strings.Replace(strings.Replace(text,
			`"issuedAt": "2026-05-27T23:58:00Z"`, `"issuedAt": "2026-05-27T23:59:00Z"`, 2),
			`"verifyResult": "ACCEPT"`, `"verifyResult": "REJECT", "rejectCategory": "SIGNATURE_INVALID"`, 1)
	}
	form := "is not of the form YYYY-MM-DDThh:mm:ss[.fraction] followed by Z, +hh:mm or -hh:mm"

	dir := t.TempDir()
	write := func(t *testing.T, name, text string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// valid.json sorts after fixture.json, so each case runs before it.
	valid := write(t, "valid.json", doc)
	var stdout, stderr bytes.Buffer
	alone := "\nsummary: 1 pass, 0 fail (1 fixtures)\n"
	if code := run([]string{valid}, &stdout, &stderr); code != 0 || !strings.HasPrefix(stdout.String(), "PASS  "+valid+"\n") || !strings.HasSuffix(stdout.String(), alone) {
		t.Fatalf("the valid copy alone: exit %d, stdout:\n%s\nstderr:\n%s", code, &stdout, &stderr)
	}
	validBlock := strings.TrimSuffix(stdout.String(), alone)

	cases := []struct{ name, doc, line string }{
		{"no clockRfc3339", withoutClock, "fixture error: verifierState.clockRfc3339: missing"},
		{"ClockRfc3339 in place of clockRfc3339", withClock(`"ClockRfc3339": "2026-05-28T00:00:00Z"`),
			"fixture error: verifierState.clockRfc3339: missing"},
		{"clockRfc3339 null", withClock(`"clockRfc3339": null`), "fixture error: verifierState.clockRfc3339: null, not a string"},
		{"clockRfc3339 with no UTC offset", withClock(`"clockRfc3339": "2026-05-28T00:00:00"`),
			`fixture error: verifierState.clockRfc3339: cannot be read as a date-time ("2026-05-28T00:00:00" has no UTC offset)`},
		{"clockRfc3339 a date alone", withClock(`"clockRfc3339": "2026-05-28"`),
			`fixture error: verifierState.clockRfc3339: cannot be read as a date-time ("2026-05-28" has no UTC offset)`},
		{"clockRfc3339 tomorrow", withClock(`"clockRfc3339": "tomorrow"`),
			`fixture error: verifierState.clockRfc3339: cannot be read as a date-time ("tomorrow" ` + form + `)`},
		{"clockRfc3339 empty", withClock(`"clockRfc3339": ""`),
			`fixture error: verifierState.clockRfc3339: cannot be read as a date-time ("" ` + form + `)`},
		{"clockRfc3339 with a one-digit hour", withClock(`"clockRfc3339": "2026-05-28T0:00:00Z"`),
			`fixture error: verifierState.clockRfc3339: cannot be read as a date-time ("2026-05-28T0:00:00Z" ` + form + `)`},
		{"no clockRfc3339 under a signature that does not verify", badSignature(withoutClock),
			"fixture error: verifierState.clockRfc3339: missing"},
		{"clockRfc3339 null under a signature that does not verify", badSignature(withClock(`"clockRfc3339": null`)),
			"fixture error: verifierState.clockRfc3339: null, not a string"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := write(t, "fixture.json", tc.doc)
			var stdout, stderr bytes.Buffer
			code := run([]string{path, valid}, &stdout, &stderr)
			want := "FAIL  " + path + "\n       " + tc.line + "\n" + validBlock + "\nsummary: 1 pass, 1 fail (2 fixtures)\n"
			if code != 1 || stdout.String() != want || stderr.Len() != 0 {
				t.Errorf("exit %d, stdout:\n%s\nstderr:\n%s\nwant exit 1, stdout:\n%s", code, &stdout, &stderr, want)
			}
		})
	}
	t.Run("a signature that does not verify, with clockRfc3339 tomorrow", func(t *testing.T) {
		path := write(t, "fixture.json", badSignature(withClock(`"clockRfc3339": "tomorrow"`)))
		var stdout, stderr bytes.Buffer
		code := run([]string{path}, &stdout, &stderr)
		want := "PASS  " + path + "\n       expected: REJECT [SIGNATURE_INVALID]\n" +
			"       observed: REJECT[SIGNATURE_INVALID: Ed25519 signature did not verify against the canonical 5-field payload]\n" +
			"\nsummary: 1 pass, 0 fail (1 fixtures)\n"
		if code != 0 || stdout.String() != want || stderr.Len() != 0 {
			t.Errorf("exit %d, stdout:\n%s\nstderr:\n%s\nwant exit 0, stdout:\n%s", code, &stdout, &stderr, want)
		}
	})
}

// readTimestamps are timestamps both verifiers read: the value, the UTC form
// the verifier puts in the signed payload, and whether the time is after the
// valid fixture's verifier clock, 2026-05-28T00:00:00Z.
// ../python/test_verify.py holds the same table as READ_TIMESTAMPS.
var readTimestamps = []struct {
	value, utc string
	afterClock bool
}{
	{"2026-05-28T00:03:00Z", "2026-05-28T00:03:00Z", true},
	{"2026-05-28T02:33:00+02:30", "2026-05-28T00:03:00Z", true},
	{"2026-05-27T23:03:00-01:00", "2026-05-28T00:03:00Z", true},
	{"2026-05-28T00:03:00-00:00", "2026-05-28T00:03:00Z", true},
	{"2026-05-28T00:03:00.999999999Z", "2026-05-28T00:03:00Z", true},
	{"2026-05-28T00:00:00.000000001Z", "2026-05-28T00:00:00Z", true},
	// A tenth digit of the fraction is cut, which leaves the clock itself.
	{"2026-05-28T00:00:00.0000000001Z", "2026-05-28T00:00:00Z", false},
	{"2024-02-29T23:30:00-01:00", "2024-03-01T00:30:00Z", false},
	{"0000-02-29T12:00:00Z", "0000-02-29T12:00:00Z", false},
	// A UTC time outside years 1 to 9999.
	{"0001-01-01T00:00:00+01:00", "0000-12-31T23:00:00Z", false},
	{"0000-01-01T00:00:00+23:59", "-0001-12-31T00:01:00Z", false},
	{"9999-12-31T23:59:59-01:00", "10000-01-01T00:59:59Z", true},
}

const timestampForm = "{} is not of the form YYYY-MM-DDThh:mm:ss[.fraction] followed by Z, +hh:mm or -hh:mm"

// unreadTimestamps are timestamps neither verifier reads, which each puts in
// the signed payload as written, and the message each gives, with {}
// standing for the value as strconv.QuoteToASCII writes it.
// time.Parse with the time.RFC3339 layout reads the one-digit hour, the
// comma before the fraction and the offsets +24:00 and +23:60.
// ../python/test_verify.py holds the same table as UNREAD_TIMESTAMPS.
var unreadTimestamps = []struct{ value, problem string }{
	{"2026-05-28T00:03Z", timestampForm},
	{"2026-05-28 00:03:00Z", timestampForm},
	{"20260528T000300Z", timestampForm},
	{"2026-W22-4T00:03:00Z", timestampForm},
	{"2026-05-28T00:03:00+0000", timestampForm},
	{"2026-05-28T00:03:00+00", timestampForm},
	{"2026-05-28T0:03:00Z", timestampForm},
	{"2026-05-28T00:03:00,5Z", timestampForm},
	{"2026-05-28t00:03:00z", timestampForm},
	{"2026-05-28T00:03:00.Z", timestampForm},
	{"2026-05-28T00:03:00Z\n", timestampForm},
	{"tomorrow", timestampForm},
	{"", timestampForm},
	// A year in fullwidth digits, characters outside ASCII that neither
	// verifier reads as digits.
	{"２０２６-05-28T00:03:00Z", timestampForm},
	{"2026-05-28T00:03:00", "{} has no UTC offset"},
	{"2026-05-28", "{} has no UTC offset"},
	{"2026-13-28T00:03:00Z", "the month of {} is out of range"},
	{"2026-02-29T00:03:00Z", "the day of {} is out of range"},
	{"2026-05-28T24:00:00Z", "the hour of {} is out of range"},
	{"2026-05-28T00:60:00Z", "the minute of {} is out of range"},
	{"2026-05-28T23:59:60Z", "the second of {} is out of range"},
	{"2026-05-28T00:03:00+24:00", "the UTC offset hour of {} is out of range"},
	{"2026-05-28T00:03:00+23:60", "the UTC offset minute of {} is out of range"},
}

// validDoc returns the valid fixture as a decoded JSON document.
func validDoc(t *testing.T) map[string]any {
	t.Helper()
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// object returns the JSON object at the member path in doc.
func object(doc map[string]any, path ...string) map[string]any {
	for _, name := range path {
		doc, _ = doc[name].(map[string]any)
	}
	return doc
}

// signChallenge signs the challenge in doc with the agent's bound key over
// the canonical payload that holds issuedAt and expiresAt as written, or as
// the strings signed names for them.
func signChallenge(t *testing.T, doc map[string]any, signed map[string]string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "agent-bound-key.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		SeedHex string `json:"seedHex"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	seed, err := hex.DecodeString(vector.SeedHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("agent-bound-key.json seedHex: %v", err)
	}
	challenge := object(doc, "challengeResponse", "challenge")
	var fields []string
	for _, name := range []string{"challenge", "agentDid", "nonce", "issuedAt", "expiresAt"} {
		value, ok := signed[name]
		if !ok {
			value, _ = challenge[name].(string)
		}
		fields = append(fields, value)
	}
	signature := ed25519.Sign(ed25519.NewKeyFromSeed(seed), []byte(strings.Join(fields, "|")))
	object(doc, "challengeResponse", "response")["signature"] = base64.RawStdEncoding.EncodeToString(signature)
}

// assertVerdict runs a file holding doc, with its expected block set to
// verdict and category, and checks that the fixture passes with that
// verdict and the reason.
func assertVerdict(t *testing.T, doc map[string]any, verdict, category, reason string) {
	t.Helper()
	expected := map[string]any{"verifyResult": verdict}
	lines := "       expected: ACCEPT\n       observed: ACCEPT\n" +
		"       signature: ed25519=true (verified against agentDid \"did:opena2a:agent:agent_conformance_test_001\" bound key)\n"
	if category != "" {
		expected["rejectCategory"] = category
		lines = fmt.Sprintf("       expected: REJECT [%s]\n       observed: REJECT[%s: %s]\n", category, category, reason)
	}
	doc["expected"] = expected
	text, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(path, append(text, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{path}, &stdout, &stderr)
	want := "PASS  " + path + "\n" + lines + "\nsummary: 1 pass, 0 fail (1 fixtures)\n"
	if code != 0 || stdout.String() != want || stderr.Len() != 0 {
		t.Errorf("exit %d, stdout:\n%s\nstderr:\n%s\nwant exit 0, stdout:\n%s", code, &stdout, &stderr, want)
	}
}

// TestEachTimestampIsReadAsInPython: the verifier puts each timestamp of
// readTimestamps in the signed payload in its UTC form, and each of
// unreadTimestamps as written.
func TestEachTimestampIsReadAsInPython(t *testing.T) {
	for _, tc := range readTimestamps {
		if got := normalizeRFC3339(tc.value); got != tc.utc {
			t.Errorf("normalizeRFC3339(%q) = %q, want %q", tc.value, got, tc.utc)
		}
	}
	for _, tc := range unreadTimestamps {
		if got := normalizeRFC3339(tc.value); got != tc.value {
			t.Errorf("normalizeRFC3339(%q) = %q, want it as written", tc.value, got)
		}
	}
}

// TestEachTimestampGetsThePythonVerdict: each timestamp of readTimestamps
// and unreadTimestamps, as a challenge issuedAt or expiresAt that the
// response echoes as written, under the shipped signature or under one made
// over the payload the verifier builds, gets the verdict, category and
// reason that ../python/verify.py gives the same file. A timestamp the
// verifier does not read, and one it reads as an instant outside the years
// 0000 to 9999 in UTC, is REJECT [PARSE_ERROR] before check 1, whatever the
// signature, with the value written as strconv.QuoteToASCII writes it. The
// cases are built from the valid fixture.
func TestEachTimestampGetsThePythonVerdict(t *testing.T) {
	const shipped = "2026-05-28T00:03:00Z"
	badSignature := "Ed25519 signature did not verify against the canonical 5-field payload"
	type timestampCase struct {
		value, signed string // the value and the form the verifier signs
		afterClock    bool
		problem       string // the message for a value outside the date-time form
	}
	var cases []timestampCase
	for _, tc := range readTimestamps {
		problem := ""
		// A UTC form with a sign or a fifth year digit is longer than shipped.
		if len(tc.utc) != len(shipped) {
			problem = "{} names an instant outside the years 0000 to 9999 in UTC"
		}
		cases = append(cases, timestampCase{tc.value, tc.utc, tc.afterClock, problem})
	}
	for _, tc := range unreadTimestamps {
		cases = append(cases, timestampCase{tc.value, tc.value, false, tc.problem})
	}
	for _, tc := range cases {
		withMember := func(member string, sign bool) map[string]any {
			doc := validDoc(t)
			object(doc, "challengeResponse", "challenge")[member] = tc.value
			object(doc, "challengeResponse", "response")[member] = tc.value
			if sign {
				signChallenge(t, doc, map[string]string{member: tc.signed})
			}
			return doc
		}
		formDefect := func(member string) string {
			return "challenge." + member + " is not an RFC 3339 date-time: " + strings.Replace(tc.problem, "{}", strconv.QuoteToASCII(tc.value), 1)
		}
		t.Run(fmt.Sprintf("expiresAt %q under the shipped signature", tc.value), func(t *testing.T) {
			switch {
			case tc.problem != "":
				assertVerdict(t, withMember("expiresAt", false), "REJECT", "PARSE_ERROR", formDefect("expiresAt"))
			case tc.signed == shipped:
				assertVerdict(t, withMember("expiresAt", false), "ACCEPT", "", "")
			default:
				assertVerdict(t, withMember("expiresAt", false), "REJECT", "SIGNATURE_INVALID", badSignature)
			}
		})
		t.Run(fmt.Sprintf("issuedAt %q signed over %q", tc.value, tc.signed), func(t *testing.T) {
			if tc.problem != "" {
				assertVerdict(t, withMember("issuedAt", true), "REJECT", "PARSE_ERROR", formDefect("issuedAt"))
			} else {
				assertVerdict(t, withMember("issuedAt", true), "ACCEPT", "", "")
			}
		})
		t.Run(fmt.Sprintf("expiresAt %q signed over %q", tc.value, tc.signed), func(t *testing.T) {
			switch {
			case tc.problem != "":
				assertVerdict(t, withMember("expiresAt", true), "REJECT", "PARSE_ERROR", formDefect("expiresAt"))
			case tc.afterClock:
				assertVerdict(t, withMember("expiresAt", true), "ACCEPT", "", "")
			default:
				assertVerdict(t, withMember("expiresAt", true), "REJECT", "CHALLENGE_EXPIRED",
					"verifier clock 2026-05-28T00:00:00Z is not before challenge.expiresAt "+tc.signed)
			}
		})
	}
}

// TestUnreadableExpiresAtReasonQuotesTheValue: the reason for a signed
// expiresAt the verifier does not read shows the value as
// strconv.QuoteToASCII writes it, whatever quotes, control characters or
// characters outside ASCII it holds: the PARSE_ERROR reason the fixture gets
// before check 1, and the CHALLENGE_EXPIRED reason the expiry check gives
// the same transcript. ../python/test_verify.py holds the same cases and
// expects the same lines.
func TestUnreadableExpiresAtReasonQuotesTheValue(t *testing.T) {
	const form = " is not of the form YYYY-MM-DDThh:mm:ss[.fraction] followed by Z, +hh:mm or -hh:mm"
	for _, tc := range []struct{ value, problem string }{
		{"tomorrow", `"tomorrow"` + form},
		{"it's \"soon\" \\", `"it's \"soon\" \\"` + form},
		{"2026-05-28T00:03:00Z\n", `"2026-05-28T00:03:00Z\n"` + form},
		{"nul\x00esc\x1bdel\x7f", `"nul\x00esc\x1bdel\x7f"` + form},
		{"nel\u0085rtl\u202e", `"nel\u0085rtl\u202e"` + form},
		{"demain à midi", `"demain \u00e0 midi"` + form},
		{"２０２６-05-28T00:03:00Z", `"\uff12\uff10\uff12\uff16-05-28T00:03:00Z"` + form},
		{"astral\U0001d400", `"astral\U0001d400"` + form},
		{"2026-05-28", `"2026-05-28" has no UTC offset`},
		{"2026-05-28T24:00:00Z", `the hour of "2026-05-28T24:00:00Z" is out of range`},
	} {
		t.Run(strconv.QuoteToASCII(tc.value), func(t *testing.T) {
			doc := validDoc(t)
			object(doc, "challengeResponse", "challenge")["expiresAt"] = tc.value
			object(doc, "challengeResponse", "response")["expiresAt"] = tc.value
			signChallenge(t, doc, nil)
			assertVerdict(t, doc, "REJECT", "PARSE_ERROR", "challenge.expiresAt is not an RFC 3339 date-time: "+tc.problem)
			text, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			f, err := parseFixture(text)
			if err != nil {
				t.Fatal(err)
			}
			want := result{verdict: "REJECT", rejectCategory: "CHALLENGE_EXPIRED", reason: "challenge.expiresAt is not RFC 3339: " + tc.problem}
			if got := verifyChallengeResponse(f.ChallengeResponse, f.VerifierState); got != want {
				t.Errorf("the checks give %+v, want %+v", got, want)
			}
		})
	}
}

// TestClockOutsideYears1To9999IsRead: a verifier clock whose UTC time falls
// in year 0 or 10000 is read, as ../python/verify.py reads it.
func TestClockOutsideYears1To9999IsRead(t *testing.T) {
	withClock := func(value string) map[string]any {
		doc := validDoc(t)
		object(doc, "verifierState")["clockRfc3339"] = value
		return doc
	}
	assertVerdict(t, withClock("0001-01-01T00:00:00+01:00"), "ACCEPT", "", "")
	assertVerdict(t, withClock("9999-12-31T23:59:59-01:00"), "REJECT", "CHALLENGE_EXPIRED",
		"verifier clock 10000-01-01T00:59:59Z is not before challenge.expiresAt 2026-05-28T00:03:00Z")
}

// probeIssuer is the issuer of every transcript the tests build at run time.
const probeIssuer = "did:opena2a:authority:issuer.example"

// probeAgent is an agent DID with an Ed25519 key generated for the test run.
type probeAgent struct {
	did  string
	priv ed25519.PrivateKey
}

func newProbeAgent(t *testing.T, did string) probeAgent {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return probeAgent{did: did, priv: priv}
}

func (a probeAgent) publicKey() ed25519.PublicKey { return a.priv.Public().(ed25519.PublicKey) }

func (a probeAgent) binding() AgentBinding {
	return AgentBinding{AgentDID: a.did, Algorithm: "Ed25519", PublicKeyHex: hex.EncodeToString(a.publicKey())}
}

// probeBytes is n bytes, each b, as unpadded base64.
func probeBytes(b byte, n int) string {
	return base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{b}, n))
}

// probeChallenge is a challenge body minted for agent by probeIssuer that
// carries nonce and expires at 2026-05-28T00:03:00Z.
func probeChallenge(agent probeAgent, nonce string) ChallengeBody {
	return ChallengeBody{
		Challenge: probeBytes(7, 32),
		AgentDID:  agent.did,
		Nonce:     nonce,
		IssuedAt:  "2026-05-27T23:58:00Z",
		ExpiresAt: "2026-05-28T00:03:00Z",
		IssuerDID: probeIssuer,
	}
}

// probeAnswer is signer's response to cb: the five challenge fields echoed
// with echoedAgentDID as the agentDid, then edit applied, and a signature
// over cb's canonical payload under signer's key.
func probeAnswer(cb ChallengeBody, signer probeAgent, echoedAgentDID string, edit func(*ResponseBody)) ResponseBody {
	r := ResponseBody{
		AgentDID:  echoedAgentDID,
		Challenge: cb.Challenge,
		Nonce:     cb.Nonce,
		IssuedAt:  cb.IssuedAt,
		ExpiresAt: cb.ExpiresAt,
		Signature: base64.RawStdEncoding.EncodeToString(ed25519.Sign(signer.priv, canonicalChallengeResponsePayload(cb))),
		PublicKey: base64.RawStdEncoding.EncodeToString(signer.publicKey()),
		KeyID:     signer.did + "#key-1",
		SignedAt:  "2026-05-27T23:58:30Z",
		Algorithm: "Ed25519",
	}
	if edit != nil {
		edit(&r)
	}
	return r
}

// runText runs the verifier on a file holding text and returns the file's
// path, the exit code and standard output; standard error must be empty.
func runText(t *testing.T, text string) (string, int, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{path}, &stdout, &stderr)
	if stderr.Len() != 0 {
		t.Errorf("stderr not empty:\n%s", &stderr)
	}
	return path, code, stdout.String()
}

// passBlock is the output of a run over one fixture that passes with the
// verdict category (empty for ACCEPT) and line: the reject reason, or the
// note an ACCEPT prints.
func passBlock(path, category, line string) string {
	if category == "" {
		return "PASS  " + path + "\n       expected: ACCEPT\n       observed: ACCEPT\n       " + line + "\n\nsummary: 1 pass, 0 fail (1 fixtures)\n"
	}
	return "PASS  " + path + "\n       expected: REJECT [" + category + "]\n       observed: REJECT[" + category + ": " + line + "]\n\nsummary: 1 pass, 0 fail (1 fixtures)\n"
}

// failBlock is the output of a run over one fixture that fails with line.
func failBlock(path, line string) string {
	return "FAIL  " + path + "\n       " + line + "\n\nsummary: 0 pass, 1 fail (1 fixtures)\n"
}

// echoMismatch is the reason for a response echo of field that differs from
// the challenge body's, for values of printable ASCII with no " or \, which
// the reason writes between double quotes as they are.
func echoMismatch(field, echoed, signed string) string {
	return "response." + field + " \"" + echoed + "\" does not match challenge." + field + " \"" + signed + "\""
}

// TestChecksReadTheChallengeBody: each of the five fields a response echoes
// must equal the challenge body's, which the signature covers, or the
// transcript is REJECT [SIGNATURE_INVALID] naming the field; the fields are
// compared as written. The bound-key check reads the challenge body's
// agentDid and the nonce check its nonce, and the trusted-issuer check runs
// fifth, REJECT [UNTRUSTED_ISSUER]. Each transcript is signed at run time
// under keys generated for the test. ../python/test_verify.py builds the same
// cases and expects the same lines.
func TestChecksReadTheChallengeBody(t *testing.T) {
	a := newProbeAgent(t, "did:opena2a:agent:probe_a")
	b := newProbeAgent(t, "did:opena2a:agent:probe_b")
	seen, fresh := probeBytes(1, 16), probeBytes(2, 16)
	cb := probeChallenge(a, fresh)
	replayed := probeChallenge(a, seen)
	state := func(issuers []string, bound ...probeAgent) VerifierState {
		vs := VerifierState{ClockRFC3339: "2026-05-28T00:00:00Z", TrustedIssuers: issuers, SeenNonces: []string{seen}}
		for _, p := range bound {
			vs.AgentBindings = append(vs.AgentBindings, p.binding())
		}
		return vs
	}
	trusted := []string{probeIssuer}
	otherIssuer := []string{"did:opena2a:authority:other.example"}
	expired := state(otherIssuer, a)
	expired.ClockRFC3339 = "2026-05-28T00:05:00Z"
	notTrusted := "challenge.issuerDid \"" + probeIssuer + "\" is not in verifierState.trustedIssuers"

	cases := []struct {
		name     string
		cr       ChallengeResponse
		vs       VerifierState
		category string // empty for ACCEPT
		line     string
	}{
		{"the challenged agent answers", ChallengeResponse{cb, probeAnswer(cb, a, a.did, nil)}, state(trusted, a),
			"", "signature: ed25519=true (verified against agentDid \"" + a.did + "\" bound key)"},
		{"the response echoes a nonce the challenge body does not carry",
			ChallengeResponse{replayed, probeAnswer(replayed, a, a.did, func(r *ResponseBody) { r.Nonce = fresh })}, state(trusted, a),
			"SIGNATURE_INVALID", echoMismatch("nonce", fresh, seen)},
		{"the challenge body's nonce was already seen", ChallengeResponse{replayed, probeAnswer(replayed, a, a.did, nil)}, state(trusted, a),
			"NONCE_REPLAY", "challenge.nonce was already seen by the verifier"},
		{"another agent answers under its own key and DID", ChallengeResponse{cb, probeAnswer(cb, b, b.did, nil)}, state(trusted, a, b),
			"SIGNATURE_INVALID", echoMismatch("agentDid", b.did, a.did)},
		{"another agent's key echoes the challenged agent's DID", ChallengeResponse{cb, probeAnswer(cb, b, a.did, nil)}, state(trusted, a, b),
			"UNTRUSTED_KEY", fmt.Sprintf("response.publicKey does not match bound key for agentDid \"%s\" (got \"%s\"..., bound is \"%s\"...)",
				a.did, hex.EncodeToString(b.publicKey())[:16], hex.EncodeToString(a.publicKey())[:16])},
		{"the challenged agent has no binding", ChallengeResponse{cb, probeAnswer(cb, a, a.did, nil)}, state(trusted, b),
			"UNTRUSTED_KEY", "challenge.agentDid \"" + a.did + "\" has no agentBinding in verifierState"},
		{"the response echoes another challenge",
			ChallengeResponse{cb, probeAnswer(cb, a, a.did, func(r *ResponseBody) { r.Challenge = probeBytes(8, 32) })}, state(trusted, a),
			"SIGNATURE_INVALID", echoMismatch("challenge", probeBytes(8, 32), cb.Challenge)},
		{"the response echoes issuedAt in another spelling of the same instant",
			ChallengeResponse{cb, probeAnswer(cb, a, a.did, func(r *ResponseBody) { r.IssuedAt = "2026-05-27T23:58:00+00:00" })}, state(trusted, a),
			"SIGNATURE_INVALID", echoMismatch("issuedAt", "2026-05-27T23:58:00+00:00", cb.IssuedAt)},
		{"the response echoes another expiresAt",
			ChallengeResponse{cb, probeAnswer(cb, a, a.did, func(r *ResponseBody) { r.ExpiresAt = "2026-05-28T00:13:00Z" })}, state(trusted, a),
			"SIGNATURE_INVALID", echoMismatch("expiresAt", "2026-05-28T00:13:00Z", cb.ExpiresAt)},
		{"an echo that differs under an unbound key",
			ChallengeResponse{replayed, probeAnswer(replayed, b, a.did, func(r *ResponseBody) { r.Nonce = fresh })}, state(trusted, a),
			"SIGNATURE_INVALID", echoMismatch("nonce", fresh, seen)},
		{"the issuer is not trusted", ChallengeResponse{cb, probeAnswer(cb, a, a.did, nil)}, state(otherIssuer, a),
			"UNTRUSTED_ISSUER", notTrusted},
		{"no issuer is trusted", ChallengeResponse{cb, probeAnswer(cb, a, a.did, nil)}, state(nil, a),
			"UNTRUSTED_ISSUER", notTrusted},
		{"an expired challenge from an untrusted issuer", ChallengeResponse{cb, probeAnswer(cb, a, a.did, nil)}, expired,
			"CHALLENGE_EXPIRED", "verifier clock 2026-05-28T00:05:00Z is not before challenge.expiresAt 2026-05-28T00:03:00Z"},
		{"a seen nonce from an untrusted issuer", ChallengeResponse{replayed, probeAnswer(replayed, a, a.did, nil)}, state(otherIssuer, a),
			"NONCE_REPLAY", "challenge.nonce was already seen by the verifier"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expected := ExpectedOutcome{VerifyResult: "ACCEPT"}
			if tc.category != "" {
				expected = ExpectedOutcome{VerifyResult: "REJECT", RejectCategory: tc.category}
			}
			cr := tc.cr
			doc, err := json.MarshalIndent(Fixture{
				Name:              "probe",
				FixtureType:       "challengeResponse",
				VerifierState:     tc.vs,
				Expected:          expected,
				ChallengeResponse: &cr,
			}, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			path, code, out := runText(t, string(doc)+"\n")
			if want := passBlock(path, tc.category, tc.line); code != 0 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 0, stdout:\n%s", code, out, want)
			}
		})
	}
}

// TestEchoAndIssuerReasonsQuoteTheValues: a response echo that differs from
// the challenge body shows both values, and the UNTRUSTED_ISSUER reason shows
// the issuerDid, each as strconv.QuoteToASCII writes it, so a line feed in a
// value is written as \n on the reason's line. The cases are built from the
// valid fixture. ../python/test_verify.py builds the same cases and expects
// the same lines.
func TestEchoAndIssuerReasonsQuoteTheValues(t *testing.T) {
	cases := []struct{ name, body, member, value, category, reason string }{
		{"issuedAt echoed in another spelling of the same instant", "response", "issuedAt", "2026-05-27T23:58:00+00:00",
			"SIGNATURE_INVALID", `response.issuedAt "2026-05-27T23:58:00+00:00" does not match challenge.issuedAt "2026-05-27T23:58:00Z"`},
		{"an issuerDid holding a line feed", "challenge", "issuerDid", "did:opena2a:authority:opena2a.org\n",
			"UNTRUSTED_ISSUER", `challenge.issuerDid "did:opena2a:authority:opena2a.org\n" is not in verifierState.trustedIssuers`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := validDoc(t)
			object(doc, "challengeResponse", tc.body)[tc.member] = tc.value
			assertVerdict(t, doc, "REJECT", tc.category, tc.reason)
		})
	}
}

// quoteProbes are values written as JSON string text, each with the text a
// reason or note line writes for it, strconv.QuoteToASCII's.
// ../python/test_verify.py holds the same table as QUOTE_PROBES.
var quoteProbes = []struct{ value, quoted string }{
	{"\"public\\u212aey\"", "\"public\\u212aey\""},
	{"\"\\u0131ssuedAt\"", "\"\\u0131ssuedAt\""},
	{"\"\\u0130d\"", "\"\\u0130d\""},
	{"\"i\\u017f\\u017fuedAt\"", "\"i\\u017f\\u017fuedAt\""},
	{"\"issued_at\"", "\"issued_at\""},
	{"\"TRUSTLEVEL\"", "\"TRUSTLEVEL\""},
	{"\"\"", "\"\""},
	{"\"did:opena2a:authority:opena2a.org \"", "\"did:opena2a:authority:opena2a.org \""},
	{"\"a\\nb\"", "\"a\\nb\""},
	{"\"nul\\u0000\"", "\"nul\\x00\""},
	{"\"del\\u007f\"", "\"del\\x7f\""},
	{"\"rtl\\u202eabc\"", "\"rtl\\u202eabc\""},
	{"\"zw\\u200bsp\"", "\"zw\\u200bsp\""},
	{"\"astral\\ud835\\udc00\"", "\"astral\\U0001d400\""},
	{"\"lone\\ud800\"", "\"lone\\ufffd\""},
	{"\"q\\\"b\\\\s\"", "\"q\\\"b\\\\s\""},
	{"\"2026-05-27T23:58:00+00:00\"", "\"2026-05-27T23:58:00+00:00\""},
}

// TestQuoteToASCIIWritesEachProbe: each value of quoteProbes, read from its
// JSON string text as the verifier reads a fixture's strings, is written as
// its quoted text, which ../python/verify.py's _quote_ascii writes too.
func TestQuoteToASCIIWritesEachProbe(t *testing.T) {
	for _, tc := range quoteProbes {
		var value string
		if err := json.Unmarshal([]byte(tc.value), &value); err != nil {
			t.Fatalf("%s: %v", tc.value, err)
		}
		if got := strconv.QuoteToASCII(value); got != tc.quoted {
			t.Errorf("%s is written as %s, want %s", tc.value, got, tc.quoted)
		}
	}
}

// nonASCIIFields holds a value outside ASCII for each signed field that
// holds no timestamp, whose characters outside ASCII are of two, three and
// four UTF-8 bytes in turn; a \u escape writes the four-byte one as a
// surrogate pair. unreadTimestamps holds one for issuedAt and expiresAt.
// ../python/test_verify.py holds the same table as NON_ASCII_FIELDS.
var nonASCIIFields = []struct{ member, value string }{
	{"agentDid", "did:web:example.org:agents:café"},
	{"challenge", "挑戦"},
	{"nonce", "nonce-\U00010348"},
}

// asciiJSON is the JSON text with each character outside ASCII written as a
// \u escape, a surrogate pair of them for a character outside the Basic
// Multilingual Plane, as Python's json.dumps writes it by default.
func asciiJSON(text string) string {
	var b strings.Builder
	for _, r := range text {
		if r < utf8.RuneSelf {
			b.WriteRune(r)
			continue
		}
		for _, u := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, `\u%04x`, u)
		}
	}
	return b.String()
}

// TestNonASCIIFieldGetsThePythonVerdict: the signed payload is the canonical
// form encoded as UTF-8, as ../python/verify.py encodes it. Each field of
// nonASCIIFields, set in the challenge body, echoed by the response and, for
// agentDid, bound in verifierState, is ACCEPT under a signature made over
// the UTF-8 payload with the agent's bound key, and REJECT
// [SIGNATURE_INVALID] under the shipped signature, whether the file writes
// the value as UTF-8 or with \u escapes. The cases are built from the valid
// fixture. ../python/test_verify.py builds the same cases and expects the
// same lines.
func TestNonASCIIFieldGetsThePythonVerdict(t *testing.T) {
	for _, tc := range nonASCIIFields {
		// The agentDid the note shows, as strconv.QuoteToASCII writes it.
		quotedDID := "\"did:opena2a:agent:agent_conformance_test_001\""
		if tc.member == "agentDid" {
			quotedDID = "\"did:web:example.org:agents:caf\\u00e9\""
		}
		for _, signed := range []bool{true, false} {
			doc := validDoc(t)
			object(doc, "challengeResponse", "challenge")[tc.member] = tc.value
			object(doc, "challengeResponse", "response")[tc.member] = tc.value
			if tc.member == "agentDid" {
				object(doc, "verifierState")["agentBindings"].([]any)[0].(map[string]any)["agentDid"] = tc.value
			}
			category, line := "", "signature: ed25519=true (verified against agentDid "+quotedDID+" bound key)"
			if signed {
				signChallenge(t, doc, nil)
				doc["expected"] = map[string]any{"verifyResult": "ACCEPT"}
			} else {
				category, line = "SIGNATURE_INVALID", "Ed25519 signature did not verify against the canonical 5-field payload"
				doc["expected"] = map[string]any{"verifyResult": "REJECT", "rejectCategory": category}
			}
			raw, err := json.MarshalIndent(doc, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			value, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatal(err)
			}
			for _, escaped := range []bool{false, true} {
				text, quoted := string(raw), string(value)
				if escaped {
					text, quoted = asciiJSON(text), asciiJSON(quoted)
				}
				t.Run(fmt.Sprintf("%s %q signed=%t escaped=%t", tc.member, tc.value, signed, escaped), func(t *testing.T) {
					if !strings.Contains(text, quoted) {
						t.Fatalf("the file does not hold %s", quoted)
					}
					if ascii := strings.IndexFunc(text, func(r rune) bool { return r >= utf8.RuneSelf }) < 0; ascii != escaped {
						t.Fatalf("the file is ASCII: %t, want %t", ascii, escaped)
					}
					path, code, out := runText(t, text+"\n")
					if want := passBlock(path, category, line); code != 0 || out != want {
						t.Errorf("exit %d, stdout:\n%s\nwant exit 0, stdout:\n%s", code, out, want)
					}
				})
			}
		}
	}
}

// TestNonJSONNumberIsALoadError: a fixture holding NaN, Infinity or -Infinity
// as a value is not RFC 8259 JSON and fails to load.
// ../../tests/test_python_verifier_json.py builds the same cases and expects
// the same lines of the Python verifier.
func TestNonJSONNumberIsALoadError(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ literal, problem string }{
		{"NaN", "invalid character 'N' looking for beginning of value"},
		{"Infinity", "invalid character 'I' looking for beginning of value"},
		{"-Infinity", "invalid character 'I' in numeric literal"},
	} {
		for _, text := range []string{
			tc.literal,
			appendMember(t, string(raw), `"note": `+tc.literal),
			appendMember(t, string(raw), `"note": [{"a": `+tc.literal+`}]`),
			appendMember(t, string(raw), `"a": 1, "a": `+tc.literal),
		} {
			path, code, out := runText(t, text)
			if want := failBlock(path, "parse error: "+tc.problem); code != 1 || out != want {
				t.Errorf("%s: exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", tc.literal, code, out, want)
			}
		}
	}
}

// TestFixtureThatIsNotUnicodeIsALoadError: a fixture file holding bytes that
// are not UTF-8, or a string value holding an unpaired surrogate escape, fails
// to load with a line giving the byte offset of the first one. A surrogate
// pair and an escaped backslash before ud800 load. The cases are built from
// the valid fixture at run time, so no file in the repository holds bytes that
// are not UTF-8. ../python/test_verify.py builds the same cases and expects
// the same lines.
func TestFixtureThatIsNotUnicodeIsALoadError(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	// set returns text with the string value of the nth member name, counted
	// from 0, written as value between its quotes.
	set := func(text, name string, n int, value string) string {
		key := strconv.Quote(name) + ": \""
		parts := strings.SplitN(text, key, n+2)
		if len(parts) != n+2 {
			t.Fatalf("the fixture writes %s fewer than %d times", key, n+1)
		}
		_, rest, _ := strings.Cut(parts[n+1], "\"")
		return strings.Join(parts[:n+1], key) + key + value + "\"" + rest
	}
	// both sets the member name in the challenge body and in the response body.
	both := func(name, challenge, response string) string {
		return set(set(doc, name, 0, challenge), name, 1, response)
	}
	const surrogate, notUTF8 = "unpaired surrogate escape ", "invalid UTF-8"
	refused := []struct{ name, doc, problem, at string }{
		{"an unpaired surrogate in a signed field", both("nonce", `a\ud800`, `a\ud800`), surrogate + `\ud800`, `\ud800`},
		{"two different unpaired surrogates in the two challenge members", both("challenge", `\ud800`, `\udbff`), surrogate + `\ud800`, `\ud800`},
		{"bytes that are not UTF-8 in a signed field", both("nonce", "a\xff", "a\xff"), notUTF8, "\xff"},
		{"an unpaired surrogate in response.challenge alone", set(doc, "challenge", 1, `\uDFFF`), surrogate + `\uDFFF`, `\uDFFF`},
		{"a high surrogate before a pair", set(doc, "nonce", 0, `\udbff\ud800\udf48`), surrogate + `\udbff`, `\udbff`},
		{"a low surrogate after a pair", set(doc, "nonce", 0, `\ud800\udf48\udf49`), surrogate + `\udf49`, `\udf49`},
		{"a high surrogate before another escape", set(doc, "nonce", 0, `\ud801\u0041`), surrogate + `\ud801`, `\ud801`},
		{"an unpaired surrogate after characters outside ASCII", set(doc, "description", 0, `挑戦\ud800`), surrogate + `\ud800`, `\ud800`},
		{"an unpaired surrogate after carriage returns", strings.ReplaceAll(set(doc, "nonce", 0, `\ud800`), "\n", "\r\n"), surrogate + `\ud800`, `\ud800`},
		{"an unpaired surrogate in a member no check reads", appendMember(t, doc, `"note": [{"a": "\ud800"}]`), surrogate + `\ud800`, `\ud800`},
		{"an unpaired surrogate in a name before one in a value", appendMember(t, doc, `"\ud800" : "\udbff"`), surrogate + `\udbff`, `\udbff`},
		{"an unpaired surrogate and a repeated member name", appendMember(t, doc, `"a": 1, "a": "\ud800"`), surrogate + `\ud800`, `\ud800`},
		{"a surrogate encoded as three bytes", set(doc, "nonce", 0, "\xed\xa0\x80"), notUTF8, "\xed"},
		{"a UTF-8 sequence cut short", set(doc, "nonce", 0, "挑\xe6\x88"), notUTF8, "\xe6\x88\""},
		{"bytes that are not UTF-8 in a member name", appendMember(t, doc, "\"\xff\": 1"), notUTF8, "\xff"},
		{"bytes that are not UTF-8 after an unpaired surrogate", both("nonce", `\ud800`, "\xff"), notUTF8, "\xff"},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			offset := strings.Index(tc.doc, tc.at)
			if offset < 0 {
				t.Fatalf("the file does not hold %q", tc.at)
			}
			path, code, out := runText(t, tc.doc)
			if want := failBlock(path, fmt.Sprintf("parse error: %s at byte offset %d", tc.problem, offset)); code != 1 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
			}
		})
	}

	loads := []struct{ name, doc string }{
		{"a surrogate pair", set(doc, "description", 0, `\ud800\udf48`)},
		{"an escaped backslash before ud800", set(doc, "description", 0, `\\ud800`)},
		{"U+FFFD as written and as an escape", set(doc, "description", 0, "\uFFFD\\ufffd")},
		{"an unpaired surrogate in a member name", appendMember(t, doc, `"\ud800" : "a"`)},
	}
	for _, tc := range loads {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			want := passBlock(path, "", "signature: ed25519=true (verified against agentDid \"did:opena2a:agent:agent_conformance_test_001\" bound key)")
			if code != 0 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 0, stdout:\n%s", code, out, want)
			}
		})
	}
}

// TestRepeatedChallengeResponseMemberIsALoadError: challengeResponse is
// fixture format around the two §5.1 bodies, so a member it writes twice
// fails the fixture to load with the line of the other repeated members, and
// a member spelled in another case is not read as challenge or response. A
// member repeated inside a body is not a load error: the fixture loads, and
// the member-name rule rejects the transcript before check 1. A body is the member
// challenge or response of the top-level challengeResponse, so a repeat in a
// top-level member named challengeResponse.challenge or
// challengeResponse.response, or in challengeResponse.challenge under a
// member with the empty name, is a load error. The cases are built from the
// valid fixture. ../python/test_verify.py builds the same cases and expects
// the same lines.
func TestRepeatedChallengeResponseMemberIsALoadError(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	container := memberText(t, doc, "challengeResponse")
	var bodies map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimPrefix(container, `"challengeResponse": `)), &bodies); err != nil {
		t.Fatal(err)
	}
	challenge, response := string(bodies["challenge"]), string(bodies["response"])
	// with returns body with member name set to value, or left out when value is nil.
	with := func(body, name string, value any) string {
		var members map[string]any
		if err := json.Unmarshal([]byte(body), &members); err != nil {
			t.Fatal(err)
		}
		if value == nil {
			delete(members, name)
		} else {
			members[name] = value
		}
		out, err := json.Marshal(members)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	// withContainer returns doc with challengeResponse written as members.
	withContainer := func(members ...string) string {
		return strings.Replace(doc, container, `"challengeResponse": {`+strings.Join(members, ", ")+`}`, 1)
	}
	m := func(name, value string) string { return strconv.Quote(name) + ": " + value }
	keyID := memberText(t, response, "keyId")

	repeats := []struct{ name, doc, member string }{
		{"response twice, the later copy without nonce", withContainer(m("challenge", challenge), m("response", response), m("response", with(response, "nonce", nil))), "challengeResponse.response"},
		{"response twice, both copies the same", withContainer(m("challenge", challenge), m("response", response), m("response", response)), "challengeResponse.response"},
		{"challenge twice, the later copy with another nonce", withContainer(m("challenge", challenge), m("challenge", with(challenge, "nonce", probeBytes(3, 16))), m("response", response)), "challengeResponse.challenge"},
		{"another member twice", withContainer(m("challenge", challenge), m("response", response), m("note", "1"), m("note", "2")), "challengeResponse.note"},
		{"a top-level member named challengeResponse.challenge", appendMember(t, doc, `"challengeResponse.challenge": {"a": 1, "a": 2}`), "challengeResponse.challenge.a"},
		{"a top-level member named challengeResponse.response", appendMember(t, doc, `"challengeResponse.response": {"a": 1, "a": 2}`), "challengeResponse.response.a"},
		{"challengeResponse.challenge inside a member with the empty name", appendMember(t, doc, `"": {"challengeResponse": {"challenge": {"a": 1, "a": 2}}}`), "challengeResponse.challenge.a"},
	}
	for _, tc := range repeats {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			if want := failBlock(path, "parse error: "+strconv.QuoteToASCII(tc.member)+": duplicate member name"); code != 1 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
			}
		})
	}

	accepts := []struct{ name, doc string }{
		{"Response beside response, with another signature", withContainer(m("challenge", challenge), m("response", response), m("Response", with(response, "signature", probeBytes(0, 64))))},
		{"Challenge beside challenge, with another nonce", withContainer(m("challenge", challenge), m("Challenge", with(challenge, "nonce", probeBytes(3, 16))), m("response", response))},
	}
	for _, tc := range accepts {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			want := passBlock(path, "", "signature: ed25519=true (verified against agentDid \"did:opena2a:agent:agent_conformance_test_001\" bound key)")
			if code != 0 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 0, stdout:\n%s", code, out, want)
			}
		})
	}

	t.Run("keyId twice inside the response body, both copies the same", func(t *testing.T) {
		path, code, out := runText(t, withContainer(m("challenge", challenge), m("response", strings.Replace(response, keyID, keyID+", "+keyID, 1))))
		want := "FAIL  " + path + "\n       expected: ACCEPT\n       observed: REJECT[PARSE_ERROR: " + memberNameReason("response", "duplicate", `"keyId"`) + "]\n\nsummary: 0 pass, 1 fail (1 fixtures)\n"
		if code != 1 || out != want {
			t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
		}
	})
}

// memberNameReason is the PARSE_ERROR reason for a member name of body,
// written as quoted, that the member-name rule refuses as defect.
func memberNameReason(body, defect, quoted string) string {
	return body + " contains " + defect + " member " + quoted + " (member names are compared exactly, after JSON escapes are resolved)"
}

// TestBodyMemberNameRuleRejectsBeforeCheck1: before check 1, an object in
// either §5.1 body that writes one member name twice, or a body member whose
// name §5.1.1 or §5.1.2 does not give that body, is REJECT [PARSE_ERROR].
// Names are compared code point for code point after JSON escapes are
// resolved, never folded, and the reason writes the name as
// strconv.QuoteToASCII writes it. The duplicate test runs over the challenge
// body, then the response body, and before the defined-name test over the
// two in the same order. In a body the duplicate test names the object that
// opens first, and in it the name whose second occurrence comes first; the
// defined-name test names the first undefined member in document order. A
// member is decoded only under its exact name, so an undefined member of
// another JSON type does not stop the fixture loading, and neither does a
// defined member that is not a string in a transcript the rule refuses. The
// cases are built from the valid fixture. ../python/test_verify.py builds the same cases and
// expects the same lines.
func TestBodyMemberNameRuleRejectsBeforeCheck1(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	container := memberText(t, doc, "challengeResponse")
	var bodies map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimPrefix(container, `"challengeResponse": `)), &bodies); err != nil {
		t.Fatal(err)
	}
	challenge, response := string(bodies["challenge"]), string(bodies["response"])
	// value returns the value of the member name of body, as written.
	value := func(body, name string) string {
		return strings.TrimPrefix(memberText(t, body, name), strconv.Quote(name)+": ")
	}
	// after returns body with members, each written as text, added after its
	// member name.
	after := func(body, name string, members ...string) string {
		member := memberText(t, body, name)
		return strings.Replace(body, member, member+", "+strings.Join(members, ", "), 1)
	}
	expected := memberText(t, doc, "expected")
	clock := memberText(t, doc, "clockRfc3339")
	// fixture returns the valid fixture with the two bodies written as given
	// and the expected outcome REJECT [PARSE_ERROR].
	fixture := func(challenge, response string) string {
		text := strings.Replace(doc, container, `"challengeResponse": {"challenge": `+challenge+`, "response": `+response+`}`, 1)
		return strings.Replace(text, expected, `"expected": {"verifyResult": "REJECT", "rejectCategory": "PARSE_ERROR"}`, 1)
	}
	agentTwice := after(response, "agentDid", `"agentDid": "did:opena2a:agent:agent_conformance_test_002"`)
	nonceEscaped := after(challenge, "nonce", "\"n\\u006fnce\": "+value(challenge, "nonce"))
	keyIDTwice := after(response, "keyId", `"keyId": `+value(response, "keyId"))
	nonceCase := after(challenge, "nonce", `"Nonce": `+value(challenge, "nonce"))

	cases := []struct{ name, doc, reason string }{
		{"a response member written twice, the second time with another DID", fixture(challenge, agentTwice),
			memberNameReason("response", "duplicate", `"agentDid"`)},
		{"a challenge member written twice with one value, the second name with an escape", fixture(nonceEscaped, response),
			memberNameReason("challenge", "duplicate", `"nonce"`)},
		{"a response member written twice with one value", fixture(challenge, keyIDTwice),
			memberNameReason("response", "duplicate", `"keyId"`)},
		{"publicKey with U+212A KELVIN SIGN in place of the K", fixture(challenge, after(response, "publicKey", "\"public\\u212aey\": "+value(response, "publicKey"))),
			memberNameReason("response", "undefined", "\"public\\u212aey\"")},
		{"issuedAt with U+0131 LATIN SMALL LETTER DOTLESS I in place of the i", fixture(challenge, after(response, "issuedAt", "\"\\u0131ssuedAt\": "+value(response, "issuedAt"))),
			memberNameReason("response", "undefined", "\"\\u0131ssuedAt\"")},
		{"issued_at", fixture(challenge, after(response, "issuedAt", `"issued_at": `+value(response, "issuedAt"))),
			memberNameReason("response", "undefined", `"issued_at"`)},
		{"PublicKey holding a number", fixture(challenge, after(response, "publicKey", `"PublicKey": 7`)),
			memberNameReason("response", "undefined", `"PublicKey"`)},
		{"a challenge member named Nonce", fixture(nonceCase, response),
			memberNameReason("challenge", "undefined", `"Nonce"`)},
		{"a member written twice in each body: the challenge body is tested first", fixture(nonceEscaped, agentTwice),
			memberNameReason("challenge", "duplicate", `"nonce"`)},
		{"an undefined challenge member and a response member written twice: the duplicate test runs first", fixture(nonceCase, keyIDTwice),
			memberNameReason("response", "duplicate", `"keyId"`)},
		{"two undefined members: the first in document order", fixture(challenge, after(after(response, "algorithm", `"a-last": 2`), "agentDid", `"x-first": 1`)),
			memberNameReason("response", "undefined", `"x-first"`)},
		{"a name written twice in an object an undefined member holds", fixture(challenge, after(response, "algorithm", `"extension": {"a": 1, "a": 2}`)),
			memberNameReason("response", "duplicate", `"a"`)},
		{"the body repeats a name after a nested object does: the object that opens first is named", fixture(challenge, after(after(response, "agentDid", `"extension": {"a": 1, "a": 2}`), "keyId", `"keyId": `+value(response, "keyId"))),
			memberNameReason("response", "duplicate", `"keyId"`)},
		{"two names written twice in one object: the second occurrence that comes first", fixture(challenge, after(response, "algorithm", `"algorithm": "Ed25519"`, `"keyId": `+value(response, "keyId"))),
			memberNameReason("response", "duplicate", `"algorithm"`)},
		{"two unpaired surrogate escapes, each decoded to U+FFFD", fixture(challenge, after(response, "algorithm", "\"\\ud800\": 1", "\"\\udbff\": 2")),
			memberNameReason("response", "duplicate", "\"\\ufffd\"")},
		{"one unpaired surrogate escape", fixture(challenge, after(response, "algorithm", "\"\\ud800\": 1")),
			memberNameReason("response", "undefined", "\"\\ufffd\"")},
		{"a challenge member written twice, the second time as a number", fixture(after(challenge, "nonce", `"nonce": 7`), response),
			memberNameReason("challenge", "duplicate", `"nonce"`)},
		{"a challenge member written twice, the first time as a number", fixture(after(challenge, "agentDid", `"nonce": 7`), response),
			memberNameReason("challenge", "duplicate", `"nonce"`)},
		{"a challenge member written twice, the second time as an object", fixture(after(challenge, "nonce", `"nonce": {"a": 1}`), response),
			memberNameReason("challenge", "duplicate", `"nonce"`)},
		{"a challenge member written twice, the second time as an object that repeats a name", fixture(after(challenge, "nonce", `"nonce": {"a": 1, "a": 2}`), response),
			memberNameReason("challenge", "duplicate", `"nonce"`)},
		{"a challenge member written once, as an object that repeats a name", fixture(strings.Replace(challenge, memberText(t, challenge, "nonce"), `"nonce": {"a": 1, "a": 2}`, 1), response),
			memberNameReason("challenge", "duplicate", `"a"`)},
		{"signedAt written twice, the second time as a number", fixture(challenge, after(response, "signedAt", `"signedAt": 7`)),
			memberNameReason("response", "duplicate", `"signedAt"`)},
		{"signedAt holding a number, and another response member written twice", fixture(challenge, strings.Replace(keyIDTwice, memberText(t, response, "signedAt"), `"signedAt": 7`, 1)),
			memberNameReason("response", "duplicate", `"keyId"`)},
		{"signedAt holding a number, and an undefined response member", fixture(challenge, strings.Replace(after(response, "keyId", `"x": 1`), memberText(t, response, "signedAt"), `"signedAt": 7`, 1)),
			memberNameReason("response", "undefined", `"x"`)},
		{"a challenge that is not an object, and a response member written twice", fixture("7", keyIDTwice),
			memberNameReason("response", "duplicate", `"keyId"`)},
		{"before check 3 reads a clock that is not a date-time", strings.Replace(fixture(challenge, agentTwice), clock, `"clockRfc3339": "not-a-time"`, 1),
			memberNameReason("response", "duplicate", `"agentDid"`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			if want := passBlock(path, "PARSE_ERROR", tc.reason); code != 0 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 0, stdout:\n%s", code, out, want)
			}
		})
	}
}

// notStrings holds a value of each JSON type that is not a string, with the
// name both verifiers give the type. ../python/test_verify.py holds the same
// table as NOT_STRINGS.
var notStrings = []struct {
	value any
	kind  string
}{
	{nil, "null"}, {7, "a number"}, {false, "a boolean"}, {[]any{}, "an array"}, {map[string]any{}, "an object"},
}

// bodyMembers holds the members AIP §5.1.1 gives the challenge body and
// §5.1.2 the response body, in the order each section writes them.
// ../python/test_verify.py holds the same table as BODY_MEMBERS.
var bodyMembers = []struct {
	body    string
	members []string
}{
	{"challenge", []string{"challenge", "agentDid", "nonce", "issuedAt", "expiresAt", "issuerDid"}},
	{"response", []string{"agentDid", "challenge", "nonce", "issuedAt", "expiresAt", "signature", "publicKey", "keyId", "signedAt", "algorithm"}},
}

// TestBodyFormRuleRejectsBeforeCheck1: before check 1 and after the rule on
// member names, a transcript with a §5.1 body outside the form AIP §5.1.1
// and §5.1.2 define is REJECT [PARSE_ERROR]: a body that is not a JSON
// object, a member its section gives it that is missing or is not a JSON
// string, null included, and a challenge issuedAt or expiresAt that is not
// an RFC 3339 date-time. The object test runs over the challenge body, then
// the response body; then the member test over the two in the same order,
// each body's members in the order its section writes them; then the
// date-time test over the challenge's issuedAt, then its expiresAt. The
// response's timestamps are not tested for the date-time form. A
// challengeResponse that writes no challenge or no response is a fixture
// error. The cases are built from the valid fixture.
// ../python/test_verify.py builds the same cases and expects the same lines.
func TestBodyFormRuleRejectsBeforeCheck1(t *testing.T) {
	const form = "is not of the form YYYY-MM-DDThh:mm:ss[.fraction] followed by Z, +hh:mm or -hh:mm"
	cr := func(doc map[string]any) map[string]any { return object(doc, "challengeResponse") }
	body := func(doc map[string]any, name string) map[string]any { return object(doc, "challengeResponse", name) }
	type formCase struct {
		name   string
		edit   func(doc map[string]any)
		reason string
	}
	var cases []formCase

	// A body that is not a JSON object.
	for _, b := range bodyMembers {
		values := append(notStrings[:4:4], struct {
			value any
			kind  string
		}{"{}", "a string"})
		for _, v := range values {
			cases = append(cases, formCase{b.body + " body that is " + v.kind,
				func(doc map[string]any) { cr(doc)[b.body] = v.value },
				b.body + " is " + v.kind + ", not a JSON object"})
		}
	}
	cases = append(cases, formCase{"neither body is an object: the challenge body is tested first",
		func(doc map[string]any) { cr(doc)["challenge"], cr(doc)["response"] = []any{}, 7 },
		"challenge is an array, not a JSON object"})

	// A member that is missing or is not a JSON string.
	for _, b := range bodyMembers {
		for _, member := range b.members {
			cases = append(cases, formCase{b.body + "." + member + " missing",
				func(doc map[string]any) { delete(body(doc, b.body), member) },
				b.body + "." + member + " is missing"})
			for _, v := range notStrings {
				cases = append(cases, formCase{b.body + "." + member + " " + v.kind,
					func(doc map[string]any) { body(doc, b.body)[member] = v.value },
					b.body + "." + member + " is " + v.kind + ", not a JSON string"})
			}
		}
	}

	// A challenge issuedAt or expiresAt that is not a date-time, echoed as
	// written, under the shipped signature and under one made over the value
	// as written.
	for _, tc := range []struct{ member, value, problem string }{
		{"issuedAt", "2026-05-27 23:58:00Z", `"2026-05-27 23:58:00Z" ` + form},
		{"expiresAt", "2026-05-28T00:03:00", `"2026-05-28T00:03:00" has no UTC offset`},
		{"issuedAt", "2026-05-27t23:58:00z", `"2026-05-27t23:58:00z" ` + form},
		{"expiresAt", "2026-05-28T00:03:60Z", `the second of "2026-05-28T00:03:60Z" is out of range`},
		{"issuedAt", "2026-02-30T00:00:00Z", `the day of "2026-02-30T00:00:00Z" is out of range`},
		{"expiresAt", "", `"" ` + form},
		{"issuedAt", "caf\u00e9 \"now\"", `"caf\u00e9 \"now\"" ` + form},
		{"issuedAt", "0000-01-01T00:00:00+00:01", `"0000-01-01T00:00:00+00:01" names an instant outside the years 0000 to 9999 in UTC`},
		{"expiresAt", "9999-12-31T23:59:00-00:01", `"9999-12-31T23:59:00-00:01" names an instant outside the years 0000 to 9999 in UTC`},
	} {
		for _, sign := range []bool{false, true} {
			cases = append(cases, formCase{fmt.Sprintf("challenge.%s %q, signed as written: %t", tc.member, tc.value, sign),
				func(doc map[string]any) {
					body(doc, "challenge")[tc.member] = tc.value
					body(doc, "response")[tc.member] = tc.value
					if sign {
						signChallenge(t, doc, nil)
					}
				},
				"challenge." + tc.member + " is not an RFC 3339 date-time: " + tc.problem})
		}
	}

	// The first defect decides.
	cases = append(cases,
		formCase{"a response that is not an object and a challenge member missing: the object test runs first",
			func(doc map[string]any) { delete(body(doc, "challenge"), "nonce"); cr(doc)["response"] = []any{} },
			"response is an array, not a JSON object"},
		formCase{"a member missing in each body: the challenge body is tested first",
			func(doc map[string]any) {
				delete(body(doc, "challenge"), "issuerDid")
				delete(body(doc, "response"), "agentDid")
			},
			"challenge.issuerDid is missing"},
		formCase{"two members of a body: the first in the order the section writes them",
			func(doc map[string]any) {
				body(doc, "response")["algorithm"] = nil
				delete(body(doc, "response"), "signature")
			},
			"response.signature is missing"},
		formCase{"a challenge issuedAt that is not a date-time and a response member missing: the member test runs first",
			func(doc map[string]any) {
				body(doc, "challenge")["issuedAt"] = "tomorrow"
				delete(body(doc, "response"), "algorithm")
			},
			"response.algorithm is missing"},
		formCase{"neither challenge timestamp is a date-time: issuedAt is tested first",
			func(doc map[string]any) {
				body(doc, "challenge")["expiresAt"] = "2026-05-28"
				body(doc, "challenge")["issuedAt"] = "2026-05-27"
			},
			`challenge.issuedAt is not an RFC 3339 date-time: "2026-05-27" has no UTC offset`},
		formCase{"an undefined challenge member and a response that is not an object: the member-name rule runs first",
			func(doc map[string]any) { body(doc, "challenge")["Nonce"] = "x"; cr(doc)["response"] = []any{} },
			memberNameReason("challenge", "undefined", `"Nonce"`)},
		formCase{"before check 3 reads a clock that is not a date-time",
			func(doc map[string]any) {
				object(doc, "verifierState")["clockRfc3339"] = "not-a-time"
				delete(body(doc, "response"), "keyId")
			},
			"response.keyId is missing"},
	)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := validDoc(t)
			tc.edit(doc)
			assertVerdict(t, doc, "REJECT", "PARSE_ERROR", tc.reason)
		})
	}

	t.Run("the response's timestamps are not tested for the date-time form", func(t *testing.T) {
		doc := validDoc(t)
		body(doc, "response")["signedAt"] = "tomorrow"
		assertVerdict(t, doc, "ACCEPT", "", "")
		for member, signed := range map[string]string{"issuedAt": "2026-05-27T23:58:00Z", "expiresAt": "2026-05-28T00:03:00Z"} {
			doc := validDoc(t)
			body(doc, "response")[member] = "tomorrow"
			assertVerdict(t, doc, "REJECT", "SIGNATURE_INVALID", echoMismatch(member, "tomorrow", signed))
		}
	})

	for _, tc := range []struct {
		name   string
		edit   func(doc map[string]any)
		member string
	}{
		{"no challenge", func(doc map[string]any) { delete(cr(doc), "challenge") }, "challenge"},
		{"no response", func(doc map[string]any) { delete(cr(doc), "response") }, "response"},
		{"neither", func(doc map[string]any) { doc["challengeResponse"] = map[string]any{} }, "challenge"},
		{"no challenge and a response that is not an object",
			func(doc map[string]any) { doc["challengeResponse"] = map[string]any{"response": []any{}} }, "challenge"},
	} {
		t.Run("a challengeResponse without a body is a fixture error: "+tc.name, func(t *testing.T) {
			doc := validDoc(t)
			tc.edit(doc)
			text, err := json.MarshalIndent(doc, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			path, code, out := runText(t, string(text)+"\n")
			if want := failBlock(path, "fixture error: challengeResponse."+tc.member+": missing"); code != 1 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
			}
		})
	}
}

// TestBodyMembersAreTheSchemaRequiredMembers: the members the form rule
// requires of each §5.1 body are the required members of its vendored AIP
// schema, in the schema's order.
func TestBodyMembersAreTheSchemaRequiredMembers(t *testing.T) {
	for i, body := range protocolMessageBodies {
		if body.name != bodyMembers[i].body || !slices.Equal(body.order, bodyMembers[i].members) {
			t.Errorf("%s body: the rule reads %v, want %s %v", body.name, body.order, bodyMembers[i].body, bodyMembers[i].members)
		}
		raw, err := os.ReadFile(filepath.Join("..", "..", "schemas", "vendor", "agent-identity-protocol", body.name+"-body-v1.schema.json"))
		if err != nil {
			t.Fatal(err)
		}
		var schema struct {
			Required []string `json:"required"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(body.order, schema.Required) {
			t.Errorf("%s body: the rule reads %v, the schema requires %v", body.name, body.order, schema.Required)
		}
	}
}

// TestBodyMemberNamesAreTheSchemaProperties: the member names the
// member-name rule gives each §5.1 body are the properties of its vendored
// AIP schema, which closes the body (additionalProperties false).
func TestBodyMemberNamesAreTheSchemaProperties(t *testing.T) {
	for _, body := range protocolMessageBodies {
		raw, err := os.ReadFile(filepath.Join("..", "..", "schemas", "vendor", "agent-identity-protocol", body.name+"-body-v1.schema.json"))
		if err != nil {
			t.Fatal(err)
		}
		var schema struct {
			Properties           map[string]json.RawMessage `json:"properties"`
			AdditionalProperties *bool                      `json:"additionalProperties"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		if schema.AdditionalProperties == nil || *schema.AdditionalProperties {
			t.Errorf("%s body schema: additionalProperties is not false", body.name)
		}
		names := map[string]bool{}
		for name := range schema.Properties {
			names[name] = true
		}
		if !maps.Equal(names, body.members) {
			t.Errorf("%s body: the rule gives %v, the schema %v", body.name, body.members, names)
		}
	}
}

// TestVerifierStateArrayMemberThatIsNotAnArrayIsAFixtureError: a
// trustedIssuers, agentBindings or seenNonces member of verifierState that is
// present must be an array or null; null and a missing member read as the
// empty array. Any other value fails the fixture when it loads, so before the
// signature check and for every fixture type, with one line naming the member
// and the value's JSON type; of two such members, the line names the first
// of agentBindings, seenNonces and trustedIssuers, in that order, whichever
// is written first. The cases are built from the valid fixture.
// ../python/test_verify.py builds the same cases and expects the same lines.
func TestVerifierStateArrayMemberThatIsNotAnArrayIsAFixtureError(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	var valid Fixture
	if err := json.Unmarshal(raw, &valid); err != nil {
		t.Fatal(err)
	}
	cb := valid.ChallengeResponse.Challenge
	binding, err := json.Marshal(valid.VerifierState.AgentBindings[0])
	if err != nil {
		t.Fatal(err)
	}
	set := func(text, name, value string) string {
		return strings.Replace(text, memberText(t, text, name), strconv.Quote(name)+": "+value, 1)
	}
	state := memberText(t, doc, "verifierState")
	without := func(name string) string {
		var members map[string]json.RawMessage
		if err := json.Unmarshal([]byte(strings.TrimPrefix(state, `"verifierState": `)), &members); err != nil {
			t.Fatal(err)
		}
		delete(members, name)
		out, err := json.Marshal(members)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Replace(doc, state, `"verifierState": `+string(out), 1)
	}
	expecting := func(text, category string) string {
		return set(text, "expected", `{"verifyResult": "REJECT", "rejectCategory": "`+category+`"}`)
	}

	values := []struct{ value, kind string }{
		{"0", "a number"}, {"7", "a number"}, {"false", "a boolean"}, {"true", "a boolean"},
		{`""`, "a string"}, {"{}", "an object"},
	}
	lookalike := map[string]struct{ value, kind string }{
		"trustedIssuers": {strconv.Quote(cb.IssuerDID), "a string"},
		"agentBindings":  {string(binding), "an object"},
		"seenNonces":     {strconv.Quote(cb.Nonce), "a string"},
	}
	for _, name := range []string{"trustedIssuers", "agentBindings", "seenNonces"} {
		for _, v := range append(values, lookalike[name]) {
			t.Run(name+" "+v.value, func(t *testing.T) {
				path, code, out := runText(t, set(doc, name, v.value))
				if want := failBlock(path, "fixture error: verifierState."+name+": "+v.kind+", not an array"); code != 1 || out != want {
					t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
				}
			})
		}
	}

	composition, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/trust-score-measured-at-included-weight-0.50.json")
	if err != nil {
		t.Fatal(err)
	}
	loadErrors := []struct{ name, doc, line string }{
		{"seenNonces 0 under a signature that does not verify",
			strings.Replace(set(doc, "seenNonces", "0"), `"issuedAt": "`+cb.IssuedAt+`"`, `"issuedAt": "2026-05-27T23:59:00Z"`, 1),
			"fixture error: verifierState.seenNonces: a number, not an array"},
		{"seenNonces 0 in a trustScoreComposition fixture",
			appendMember(t, string(composition), `"verifierState": {"seenNonces": 0}`),
			"fixture error: verifierState.seenNonces: a number, not an array"},
		{"two members that are not arrays, seenNonces written first",
			set(doc, "verifierState", `{"seenNonces": 0, "clockRfc3339": "`+valid.VerifierState.ClockRFC3339+`", "trustedIssuers": "", "agentBindings": []}`),
			"fixture error: verifierState.seenNonces: a number, not an array"},
		{"two members that are not arrays, trustedIssuers written first",
			set(set(doc, "seenNonces", "0"), "trustedIssuers", `""`),
			"fixture error: verifierState.seenNonces: a number, not an array"},
	}
	for _, tc := range loadErrors {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			if want := failBlock(path, tc.line); code != 1 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
			}
		})
	}

	accepted := "signature: ed25519=true (verified against agentDid \"" + cb.AgentDID + "\" bound key)"
	noBinding := "challenge.agentDid \"" + cb.AgentDID + "\" has no agentBinding in verifierState"
	notTrusted := "challenge.issuerDid \"" + cb.IssuerDID + "\" is not in verifierState.trustedIssuers"
	empties := []struct{ name, doc, category, line string }{
		{"seenNonces null", set(doc, "seenNonces", "null"), "", accepted},
		{"no seenNonces", without("seenNonces"), "", accepted},
		{"agentBindings null", expecting(set(doc, "agentBindings", "null"), "UNTRUSTED_KEY"), "UNTRUSTED_KEY", noBinding},
		{"no agentBindings", expecting(without("agentBindings"), "UNTRUSTED_KEY"), "UNTRUSTED_KEY", noBinding},
		{"trustedIssuers null", expecting(set(doc, "trustedIssuers", "null"), "UNTRUSTED_ISSUER"), "UNTRUSTED_ISSUER", notTrusted},
		{"no trustedIssuers", expecting(without("trustedIssuers"), "UNTRUSTED_ISSUER"), "UNTRUSTED_ISSUER", notTrusted},
	}
	for _, tc := range empties {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			if want := passBlock(path, tc.category, tc.line); code != 0 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 0, stdout:\n%s", code, out, want)
			}
		})
	}
}

// TestTrustedIssuersEntryThatIsNotAStringIsAFixtureError: each entry of a
// verifierState.trustedIssuers array must be a non-empty string. An entry of
// another JSON type, null included, or the empty string fails the fixture
// when it loads, so before the signature check and for every fixture type,
// with one line naming the first such entry and its JSON type, or that it is
// empty; a seenNonces that is not an array is named before it. A non-empty
// string entry is compared as written. The cases are built from the valid
// fixture, and one from a trustScoreComposition fixture.
// ../python/test_verify.py builds the same cases and expects the same lines.
func TestTrustedIssuersEntryThatIsNotAStringIsAFixtureError(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	var valid Fixture
	if err := json.Unmarshal(raw, &valid); err != nil {
		t.Fatal(err)
	}
	cb := valid.ChallengeResponse.Challenge
	issuer := strconv.Quote(cb.IssuerDID)
	set := func(text, name, value string) string {
		return strings.Replace(text, memberText(t, text, name), strconv.Quote(name)+": "+value, 1)
	}
	entryLine := func(index int, kind string) string {
		return fmt.Sprintf("fixture error: verifierState.trustedIssuers[%d]: %s, not a string", index, kind)
	}
	emptyLine := func(index int) string {
		return fmt.Sprintf("fixture error: verifierState.trustedIssuers[%d]: an empty string", index)
	}

	entries := []struct{ value, kind string }{
		{"0", "a number"}, {"5", "a number"}, {"false", "a boolean"}, {"true", "a boolean"},
		{"null", "null"}, {"[]", "an array"}, {"[" + issuer + "]", "an array"}, {"{}", "an object"},
	}
	for _, e := range entries {
		// The entry alone, at index 0, and after the trusted issuer, at index 1.
		for index, issuers := range []string{"[" + e.value + "]", "[" + issuer + ", " + e.value + "]"} {
			t.Run(fmt.Sprintf("entry %d %s", index, e.value), func(t *testing.T) {
				path, code, out := runText(t, set(doc, "trustedIssuers", issuers))
				if want := failBlock(path, entryLine(index, e.kind)); code != 1 || out != want {
					t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
				}
			})
		}
	}

	composition, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/trust-score-measured-at-included-weight-0.50.json")
	if err != nil {
		t.Fatal(err)
	}
	loadErrors := []struct{ name, doc, line string }{
		{"two entries that are not strings", set(doc, "trustedIssuers", "[5, null]"), entryLine(0, "a number")},
		{"an entry 5 under a signature that does not verify",
			strings.Replace(set(doc, "trustedIssuers", "["+issuer+", 5]"), `"issuedAt": "`+cb.IssuedAt+`"`, `"issuedAt": "2026-05-27T23:59:00Z"`, 1),
			entryLine(1, "a number")},
		{"an entry 5 in a trustScoreComposition fixture",
			appendMember(t, string(composition), `"verifierState": {"trustedIssuers": [5]}`),
			entryLine(0, "a number")},
		{"an entry 5 written before a seenNonces 0",
			set(set(doc, "seenNonces", "0"), "trustedIssuers", "[5]"),
			"fixture error: verifierState.seenNonces: a number, not an array"},
		{"an empty string entry before the issuer", set(doc, "trustedIssuers", `["", `+issuer+`]`), emptyLine(0)},
		{"an empty string entry alone",
			set(set(doc, "trustedIssuers", `[""]`), "expected", `{"verifyResult": "REJECT", "rejectCategory": "UNTRUSTED_ISSUER"}`),
			emptyLine(0)},
		{"an empty string entry after the issuer", set(doc, "trustedIssuers", "["+issuer+`, ""]`), emptyLine(1)},
		{"an empty string entry after a null entry", set(doc, "trustedIssuers", `[null, ""]`), entryLine(0, "null")},
		{"an empty string entry under a signature that does not verify",
			strings.Replace(set(doc, "trustedIssuers", "["+issuer+`, ""]`), `"issuedAt": "`+cb.IssuedAt+`"`, `"issuedAt": "2026-05-27T23:59:00Z"`, 2),
			emptyLine(1)},
		{"an empty string entry in a trustScoreComposition fixture",
			appendMember(t, string(composition), `"verifierState": {"trustedIssuers": [""]}`),
			emptyLine(0)},
	}
	for _, tc := range loadErrors {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			if want := failBlock(path, tc.line); code != 1 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
			}
		})
	}

	accepted := "signature: ed25519=true (verified against agentDid \"" + cb.AgentDID + "\" bound key)"
	notTrusted := "challenge.issuerDid \"" + cb.IssuerDID + "\" is not in verifierState.trustedIssuers"
	stringEntries := []struct{ name, doc, category, line string }{
		{"another issuer's DID before the issuer", set(doc, "trustedIssuers", `["did:opena2a:authority:example.org", `+issuer+`]`), "", accepted},
		{"a space before the issuer", set(doc, "trustedIssuers", `[" ", `+issuer+`]`), "", accepted},
		{"the issuer with a space after it, alone",
			set(set(doc, "trustedIssuers", "["+strconv.Quote(cb.IssuerDID+" ")+"]"), "expected", `{"verifyResult": "REJECT", "rejectCategory": "UNTRUSTED_ISSUER"}`),
			"UNTRUSTED_ISSUER", notTrusted},
	}
	for _, tc := range stringEntries {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			if want := passBlock(path, tc.category, tc.line); code != 0 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 0, stdout:\n%s", code, out, want)
			}
		})
	}
}

// TestVerifierStateArrayEntryOfAnotherTypeIsAFixtureError: each entry of a
// verifierState.agentBindings array must be an object, and each entry of a
// verifierState.seenNonces array a non-empty string. Any other entry, null
// included, fails the fixture when it loads, so before the signature check
// and for every fixture type, with one line naming the first such entry and
// its JSON type, or that it is empty. The members are checked in the order
// agentBindings, seenNonces, trustedIssuers, whichever is written first, the
// entries of each after its value. The cases are built from the valid
// fixture, and two from a trustScoreComposition fixture.
// ../python/test_verify.py builds the same cases and expects the same lines.
func TestVerifierStateArrayEntryOfAnotherTypeIsAFixtureError(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	var valid Fixture
	if err := json.Unmarshal(raw, &valid); err != nil {
		t.Fatal(err)
	}
	cb := valid.ChallengeResponse.Challenge
	bound, err := json.Marshal(valid.VerifierState.AgentBindings[0])
	if err != nil {
		t.Fatal(err)
	}
	other := valid.VerifierState.AgentBindings[0]
	other.AgentDID = "did:opena2a:agent:not_bound"
	unbound, err := json.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	// A nonce the verifier has seen that is not the challenge's.
	seen := strconv.Quote(probeBytes(9, 16))
	set := func(text, name, value string) string {
		return strings.Replace(text, memberText(t, text, name), strconv.Quote(name)+": "+value, 1)
	}
	line := func(name string, index int, problem string) string {
		return fmt.Sprintf("fixture error: verifierState.%s[%d]: %s", name, index, problem)
	}
	// A later issuedAt in the challenge body and in the response's echo of it
	// keeps the echo and is a signature that does not verify.
	badSignature := func(text string) string {
		return strings.Replace(text, `"issuedAt": "`+cb.IssuedAt+`"`, `"issuedAt": "2026-05-27T23:59:00Z"`, 2)
	}
	composition, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/trust-score-measured-at-included-weight-0.50.json")
	if err != nil {
		t.Fatal(err)
	}

	type testCase struct{ name, doc, line string }
	var cases []testCase
	for _, e := range []struct{ label, value, problem string }{
		{"null", "null", "null, not an object"}, {"0", "0", "a number, not an object"},
		{"false", "false", "a boolean, not an object"}, {"empty string", `""`, "a string, not an object"},
		{"agentDid string", strconv.Quote(cb.AgentDID), "a string, not an object"},
		{"empty array", "[]", "an array, not an object"},
		{"bound entry in an array", "[" + string(bound) + "]", "an array, not an object"},
	} {
		cases = append(cases,
			testCase{"agentBindings entry " + e.label + " alone", set(doc, "agentBindings", "["+e.value+"]"), line("agentBindings", 0, e.problem)},
			testCase{"agentBindings entry " + e.label + " before the bound entry", set(doc, "agentBindings", "["+e.value+", "+string(bound)+"]"), line("agentBindings", 0, e.problem)},
			testCase{"agentBindings entry " + e.label + " after the bound entry", set(doc, "agentBindings", "["+string(bound)+", "+e.value+"]"), line("agentBindings", 1, e.problem)},
		)
	}
	for _, e := range []struct{ label, value, problem string }{
		{"null", "null", "null, not a string"}, {"0", "0", "a number, not a string"}, {"1", "1", "a number, not a string"},
		{"true", "true", "a boolean, not a string"}, {"empty array", "[]", "an array, not a string"},
		{"challenge nonce in an array", "[" + strconv.Quote(cb.Nonce) + "]", "an array, not a string"},
		{"empty object", "{}", "an object, not a string"}, {"empty string", `""`, "an empty string"},
	} {
		cases = append(cases,
			testCase{"seenNonces entry " + e.label + " alone", set(doc, "seenNonces", "["+e.value+"]"), line("seenNonces", 0, e.problem)},
			testCase{"seenNonces entry " + e.label + " after a seen nonce", set(doc, "seenNonces", "["+seen+", "+e.value+"]"), line("seenNonces", 1, e.problem)},
		)
	}
	cases = append(cases,
		testCase{`seenNonces [null, ""]`, set(doc, "seenNonces", `[null, ""]`), line("seenNonces", 0, "null, not a string")},
		testCase{"an agentBindings entry null under a signature that does not verify",
			badSignature(set(doc, "agentBindings", "[null, "+string(bound)+"]")), line("agentBindings", 0, "null, not an object")},
		testCase{"a seenNonces entry empty under a signature that does not verify",
			badSignature(set(doc, "seenNonces", `[""]`)), line("seenNonces", 0, "an empty string")},
		testCase{"an agentBindings entry null in a trustScoreComposition fixture",
			appendMember(t, string(composition), `"verifierState": {"agentBindings": [null]}`), line("agentBindings", 0, "null, not an object")},
		testCase{"a seenNonces entry empty in a trustScoreComposition fixture",
			appendMember(t, string(composition), `"verifierState": {"seenNonces": [""]}`), line("seenNonces", 0, "an empty string")},
		testCase{"a trustedIssuers entry 5 written before a seenNonces entry 5",
			set(set(doc, "trustedIssuers", "[5]"), "seenNonces", "[5]"), line("seenNonces", 0, "a number, not a string")},
		testCase{"an agentBindings entry null and a seenNonces entry null",
			set(set(doc, "agentBindings", "[null]"), "seenNonces", "[null]"), line("agentBindings", 0, "null, not an object")},
		testCase{"an agentBindings entry null and a seenNonces 0",
			set(set(doc, "agentBindings", "[null]"), "seenNonces", "0"), line("agentBindings", 0, "null, not an object")},
		testCase{"an agentBindings 0 and a seenNonces entry null",
			set(set(doc, "agentBindings", "0"), "seenNonces", "[null]"), "fixture error: verifierState.agentBindings: a number, not an array"},
		testCase{"a seenNonces entry empty and a trustedIssuers 0",
			set(set(doc, "seenNonces", `[""]`), "trustedIssuers", "0"), line("seenNonces", 0, "an empty string")},
	)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			if want := failBlock(path, tc.line); code != 1 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
			}
		})
	}

	accepted := "signature: ed25519=true (verified against agentDid \"" + cb.AgentDID + "\" bound key)"
	for _, tc := range []struct{ name, doc string }{
		{"seenNonces holding another nonce", set(doc, "seenNonces", "["+seen+"]")},
		{"seenNonces holding a space", set(doc, "seenNonces", `[" "]`)},
		{"agentBindings with an entry for another agentDid before the bound entry",
			set(doc, "agentBindings", "["+string(unbound)+", "+string(bound)+"]")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			if want := passBlock(path, "", accepted); code != 0 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 0, stdout:\n%s", code, out, want)
			}
		})
	}
}

// TestAgentBindingMemberOrClockThatIsMissingOrNotAStringIsAFixtureError: each
// verifierState.agentBindings entry must hold an agentDid, an algorithm and a
// publicKeyHex, each a string, and a verifierState.clockRfc3339 that is
// written must be a string, which a challengeResponse fixture must write.
// Anything else, null included, fails the fixture when it loads, so before
// the signature check and for every fixture type, with one line naming the
// first such member: the members of an entry in the order agentDid,
// algorithm, publicKeyHex, each entry before the next, agentBindings before
// clockRfc3339, and clockRfc3339 before seenNonces and trustedIssuers. A
// string is read as written: an agentDid no challenge names binds nothing, a
// clockRfc3339 the verifier does not read as a date-time fails the fixture
// when the expiry check reads it, and a trustScoreComposition fixture reads
// neither. The cases are built from the valid fixture, and some from a
// trustScoreComposition fixture. ../python/test_verify.py builds the same
// cases and expects the same lines.
func TestAgentBindingMemberOrClockThatIsMissingOrNotAStringIsAFixtureError(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	var valid Fixture
	if err := json.Unmarshal(raw, &valid); err != nil {
		t.Fatal(err)
	}
	agent := valid.ChallengeResponse.Challenge.AgentDID
	validClock := valid.VerifierState.ClockRFC3339
	bindings := memberText(t, doc, "agentBindings")
	var entries []map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(bindings, `"agentBindings": `)), &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0]["agentDid"] != agent {
		t.Fatalf("the valid fixture writes the agentBindings entries %v, want one for %s", entries, agent)
	}
	// bound returns a copy of the bound entry with the members of set added
	// or replaced and the members named in unset removed.
	bound := func(set map[string]any, unset ...string) map[string]any {
		entry := maps.Clone(entries[0])
		maps.Copy(entry, set)
		for _, name := range unset {
			delete(entry, name)
		}
		return entry
	}
	// withEntries returns doc with agentBindings holding the entries; a nil
	// entry is written as null.
	withEntries := func(list ...map[string]any) string {
		t.Helper()
		edited, err := json.Marshal(list)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Replace(doc, bindings, `"agentBindings": `+string(edited), 1)
	}
	set := func(text, name, value string) string {
		return strings.Replace(text, memberText(t, text, name), strconv.Quote(name)+": "+value, 1)
	}
	clockMember := memberText(t, doc, "clockRfc3339")
	// The member and the line break and indentation after it.
	withoutClock := strings.Replace(doc, clockMember+",\n    ", "", 1)
	if withoutClock == doc {
		t.Fatal("the valid fixture does not write clockRfc3339 before another verifierState member")
	}
	// A later issuedAt in the challenge body and in the response's echo of it
	// keeps the echo and is a signature that does not verify.
	badSignature := func(text string) string {
		return strings.Replace(text, `"issuedAt": "2026-05-27T23:58:00Z"`, `"issuedAt": "2026-05-27T23:59:00Z"`, 2)
	}
	expecting := func(text, category string) string {
		return set(text, "expected", `{"verifyResult": "REJECT", "rejectCategory": "`+category+`"}`)
	}
	composition, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/trust-score-measured-at-included-weight-0.50.json")
	if err != nil {
		t.Fatal(err)
	}
	entryLine := func(index int, member, problem string) string {
		return fmt.Sprintf("fixture error: verifierState.agentBindings[%d].%s: %s", index, member, problem)
	}
	clockLine := func(problem string) string { return "fixture error: verifierState.clockRfc3339: " + problem }

	type testCase struct{ name, doc, line string }
	var cases []testCase
	for _, member := range []string{"agentDid", "algorithm", "publicKeyHex"} {
		cases = append(cases, testCase{"no " + member, withEntries(bound(nil, member)), entryLine(0, member, "missing")})
		for _, v := range []struct {
			label string
			value any
			kind  string
		}{
			{"null", nil, "null"}, {"7", 7, "a number"}, {"true", true, "a boolean"},
			{"empty array", []any{}, "an array"}, {"empty object", map[string]any{}, "an object"},
		} {
			cases = append(cases, testCase{member + " " + v.label, withEntries(bound(map[string]any{member: v.value})),
				entryLine(0, member, v.kind+", not a string")})
		}
	}
	for _, v := range []struct{ label, value, kind string }{
		{"null", "null", "null"}, {"7", "7", "a number"}, {"false", "false", "a boolean"},
		{"empty array", "[]", "an array"}, {"empty object", "{}", "an object"},
		{"the clock in an array", "[" + strconv.Quote(validClock) + "]", "an array"},
	} {
		cases = append(cases, testCase{"clockRfc3339 " + v.label, set(doc, "clockRfc3339", v.value), clockLine(v.kind + ", not a string")})
	}
	cases = append(cases,
		testCase{"no clockRfc3339", withoutClock, clockLine("missing")},
		testCase{"AgentDid in place of agentDid", withEntries(bound(map[string]any{"AgentDid": agent}, "agentDid")), entryLine(0, "agentDid", "missing")},
		testCase{"agentDid 7 and publicKeyHex 7", withEntries(bound(map[string]any{"agentDid": 7, "publicKeyHex": 7})), entryLine(0, "agentDid", "a number, not a string")},
		testCase{"no algorithm and publicKeyHex null", withEntries(bound(map[string]any{"publicKeyHex": nil}, "algorithm")), entryLine(0, "algorithm", "missing")},
		testCase{"the bound entry before an entry whose agentDid is 7", withEntries(bound(nil), bound(map[string]any{"agentDid": 7})),
			entryLine(1, "agentDid", "a number, not a string")},
		testCase{"an entry with no agentDid before a null entry", withEntries(bound(nil, "agentDid"), nil), entryLine(0, "agentDid", "missing")},
		testCase{"an entry with no agentDid and clockRfc3339 7", set(withEntries(bound(nil, "agentDid")), "clockRfc3339", "7"), entryLine(0, "agentDid", "missing")},
		testCase{"clockRfc3339 7 and a seenNonces entry null", set(set(doc, "clockRfc3339", "7"), "seenNonces", "[null]"), clockLine("a number, not a string")},
		testCase{"clockRfc3339 null and trustedIssuers 0", set(set(doc, "clockRfc3339", "null"), "trustedIssuers", "0"), clockLine("null, not a string")},
		testCase{"agentDid 7 under a signature that does not verify", badSignature(withEntries(bound(map[string]any{"agentDid": 7}))),
			entryLine(0, "agentDid", "a number, not a string")},
		testCase{"clockRfc3339 null under a signature that does not verify", badSignature(set(doc, "clockRfc3339", "null")), clockLine("null, not a string")},
		testCase{"no clockRfc3339 under a signature that does not verify", badSignature(withoutClock), clockLine("missing")},
		testCase{"algorithm 7 in a trustScoreComposition fixture",
			appendMember(t, string(composition), `"verifierState": {"agentBindings": [{"agentDid": `+strconv.Quote(agent)+`, "algorithm": 7}]}`),
			entryLine(0, "algorithm", "a number, not a string")},
		testCase{"clockRfc3339 7 in a trustScoreComposition fixture", appendMember(t, string(composition), `"verifierState": {"clockRfc3339": 7}`),
			clockLine("a number, not a string")},
		testCase{"clockRfc3339 null in a trustScoreComposition fixture", appendMember(t, string(composition), `"verifierState": {"clockRfc3339": null}`),
			clockLine("null, not a string")},
	)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			if want := failBlock(path, tc.line); code != 1 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
			}
		})
	}

	accepted := "signature: ed25519=true (verified against agentDid \"" + agent + "\" bound key)"
	noBinding := "challenge.agentDid \"" + agent + "\" has no agentBinding in verifierState"
	for _, tc := range []struct{ name, doc, category, line string }{
		{"agentDid empty", expecting(withEntries(bound(map[string]any{"agentDid": ""})), "UNTRUSTED_KEY"), "UNTRUSTED_KEY", noBinding},
		{"algorithm empty", withEntries(bound(map[string]any{"algorithm": ""})), "", accepted},
		{"a signature that does not verify, with clockRfc3339 tomorrow",
			expecting(badSignature(set(doc, "clockRfc3339", `"tomorrow"`)), "SIGNATURE_INVALID"),
			"SIGNATURE_INVALID", "Ed25519 signature did not verify against the canonical 5-field payload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			if want := passBlock(path, tc.category, tc.line); code != 0 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 0, stdout:\n%s", code, out, want)
			}
		})
	}

	_, _, shipped := runText(t, string(composition))
	for _, tc := range []struct{ name, doc string }{
		{"a trustScoreComposition fixture with a verifierState that writes no clockRfc3339",
			appendMember(t, string(composition), `"verifierState": {}`)},
		{"a trustScoreComposition fixture with clockRfc3339 tomorrow",
			appendMember(t, string(composition), `"verifierState": {"clockRfc3339": "tomorrow"}`)},
		{"a trustScoreComposition fixture with an entry whose members are empty",
			appendMember(t, string(composition), `"verifierState": {"agentBindings": [{"agentDid": "", "algorithm": "", "publicKeyHex": ""}]}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			_, block, _ := strings.Cut(shipped, "\n")
			if want := "PASS  " + path + "\n" + block; code != 0 || out != want || !strings.HasPrefix(shipped, "PASS  ") {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 0, stdout:\n%s", code, out, want)
			}
		})
	}
}

// TestChallengeResponseFixtureWithoutAVerifierStateObjectIsAFixtureError: a
// challengeResponse fixture must carry a verifierState object. One that
// writes no verifierState member, or one that is not an object, null
// included, fails the fixture when it loads, so before the signature check
// and before its challengeResponse member is read, with one line naming
// verifierState. A trustScoreComposition fixture needs no verifierState, a
// null one is read as none, and one with an empty object passes too. The
// cases are built from the valid fixture and a trustScoreComposition fixture.
// ../python/test_verify.py builds the same cases and expects the same lines.
func TestChallengeResponseFixtureWithoutAVerifierStateObjectIsAFixtureError(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	state := memberText(t, doc, "verifierState")
	withState := func(text, value string) string {
		return strings.Replace(text, state, `"verifierState": `+value, 1)
	}
	// The member and the line break and indentation after it.
	without := strings.Replace(doc, state+",\n  ", "", 1)
	if without == doc {
		t.Fatal("the valid fixture does not write verifierState before another member")
	}
	payload := memberText(t, without, "challengeResponse")
	neither := strings.Replace(without, ",\n  "+payload, "", 1)
	if neither == without {
		t.Fatal("the valid fixture does not write challengeResponse after another member")
	}
	issuedAt := `"issuedAt": "2026-05-27T23:58:00Z"`
	if strings.Count(doc, issuedAt) != 2 {
		t.Fatalf("the valid fixture does not write %s in both bodies", issuedAt)
	}
	// A later issuedAt in the challenge body and in the response's echo of it
	// keeps the echo and is a signature that does not verify.
	badSignature := strings.ReplaceAll(withState(doc, "null"), issuedAt, `"issuedAt": "2026-05-27T23:59:00Z"`)

	cases := []struct{ name, doc, line string }{
		{"no verifierState", without, "fixture error: verifierState: missing"},
		{"VerifierState in place of verifierState",
			strings.Replace(doc, state, `"VerifierState"`+strings.TrimPrefix(state, `"verifierState"`), 1),
			"fixture error: verifierState: missing"},
		{"verifierState null", withState(doc, "null"), "fixture error: verifierState: null, not an object"},
		{"verifierState 0", withState(doc, "0"), "fixture error: verifierState: a number, not an object"},
		{"verifierState false", withState(doc, "false"), "fixture error: verifierState: a boolean, not an object"},
		{`verifierState ""`, withState(doc, `""`), "fixture error: verifierState: a string, not an object"},
		{"verifierState []", withState(doc, "[]"), "fixture error: verifierState: an array, not an object"},
		{"verifierState an array holding the valid verifierState",
			withState(doc, "["+strings.TrimPrefix(state, `"verifierState": `)+"]"),
			"fixture error: verifierState: an array, not an object"},
		{"verifierState null under a signature that does not verify", badSignature,
			"fixture error: verifierState: null, not an object"},
		{"no verifierState and no challengeResponse", neither, "fixture error: verifierState: missing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			if want := failBlock(path, tc.line); code != 1 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
			}
		})
	}

	composition, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/trust-score-measured-at-included-weight-0.50.json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(composition), `"verifierState"`) {
		t.Fatal("the trustScoreComposition fixture writes a verifierState")
	}
	_, _, shipped := runText(t, string(composition))
	for _, tc := range []struct{ name, doc string }{
		{"a trustScoreComposition fixture with no verifierState", string(composition)},
		{"a trustScoreComposition fixture with verifierState null", appendMember(t, string(composition), `"verifierState": null`)},
		{"a trustScoreComposition fixture with verifierState {}", appendMember(t, string(composition), `"verifierState": {}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			_, block, _ := strings.Cut(shipped, "\n")
			if want := "PASS  " + path + "\n" + block; code != 0 || out != want || !strings.HasPrefix(shipped, "PASS  ") {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 0, stdout:\n%s", code, out, want)
			}
		})
	}
}

// TestVerifierStateOfAnotherFixtureTypeThatIsNotAnObjectOrNullIsAFixtureError:
// in a fixture of a fixtureType other than challengeResponse, a verifierState
// that is neither an object nor null fails the fixture when it loads, so
// before its trustScoreComposition member is read, with one line naming
// verifierState; a null one is read as none. The cases are built from a
// trustScoreComposition fixture, two of them with its fixtureType changed to
// a type this verifier skips. ../python/test_verify.py builds the same cases
// and expects the same lines.
func TestVerifierStateOfAnotherFixtureTypeThatIsNotAnObjectOrNullIsAFixtureError(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/trust-score-measured-at-included-weight-0.50.json")
	if err != nil {
		t.Fatal(err)
	}
	composition := string(raw)
	if strings.Contains(composition, `"verifierState"`) {
		t.Fatal("the trustScoreComposition fixture writes a verifierState")
	}
	withState := func(text, value string) string {
		return appendMember(t, text, `"verifierState": `+value)
	}
	payload := memberText(t, composition, "trustScoreComposition")
	noPayload := strings.Replace(composition, ",\n  "+payload, "", 1)
	if noPayload == composition {
		t.Fatal("the trustScoreComposition fixture does not write trustScoreComposition after another member")
	}
	fixtureType := `"fixtureType": "trustScoreComposition"`
	otherType := strings.Replace(composition, fixtureType, `"fixtureType": "otherType"`, 1)
	if otherType == composition {
		t.Fatalf("the trustScoreComposition fixture does not write %s", fixtureType)
	}

	cases := []struct{ name, doc, line string }{
		{"verifierState 0", withState(composition, "0"), "fixture error: verifierState: a number, not an object"},
		{"verifierState false", withState(composition, "false"), "fixture error: verifierState: a boolean, not an object"},
		{`verifierState "x"`, withState(composition, `"x"`), "fixture error: verifierState: a string, not an object"},
		{"verifierState []", withState(composition, "[]"), "fixture error: verifierState: an array, not an object"},
		{"verifierState 0 and no trustScoreComposition", withState(noPayload, "0"),
			"fixture error: verifierState: a number, not an object"},
		{"verifierState 0 in a fixture of a type this verifier skips", withState(otherType, "0"),
			"fixture error: verifierState: a number, not an object"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			if want := failBlock(path, tc.line); code != 1 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
			}
		})
	}

	t.Run("verifierState null in a fixture of a type this verifier skips", func(t *testing.T) {
		path, code, out := runText(t, withState(otherType, "null"))
		want := "SKIP  " + path + "\n       fixtureType=\"otherType\" (this verifier handles challengeResponse and trustScoreComposition)\n" +
			"\nsummary: 1 pass, 0 fail (1 fixtures)\n"
		if code != 0 || out != want {
			t.Errorf("exit %d, stdout:\n%s\nwant exit 0, stdout:\n%s", code, out, want)
		}
	})
}

// TestSkipLineWritesTheFixtureTypeAsDecoded: a fixture whose fixtureType is
// neither challengeResponse nor trustScoreComposition is skipped, which
// counts as a pass, with one line that writes the fixtureType as
// encoding/json decodes it into a string: a fixture with no fixtureType
// member, one whose fixtureType is null and one that writes FixtureType in
// its place each print the empty string "", as does fixtureType "", and
// fixtureType "otherType" prints "otherType". The cases are built from the
// valid fixture. ../python/test_verify.py builds the same cases and expects
// the same lines.
func TestSkipLineWritesTheFixtureTypeAsDecoded(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	member := memberText(t, doc, "fixtureType")
	withType := func(value string) string {
		return strings.Replace(doc, member, `"fixtureType": `+value, 1)
	}
	// The member and the line break and indentation after it.
	without := strings.Replace(doc, member+",\n  ", "", 1)
	if without == doc {
		t.Fatal("the valid fixture does not write fixtureType before another member")
	}

	cases := []struct{ name, doc, fixtureType string }{
		{"no fixtureType", without, ""},
		{"fixtureType null", withType("null"), ""},
		{"FixtureType in place of fixtureType",
			strings.Replace(doc, member, `"FixtureType"`+strings.TrimPrefix(member, `"fixtureType"`), 1), ""},
		{`fixtureType ""`, withType(`""`), ""},
		{"fixtureType otherType", withType(`"otherType"`), "otherType"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			want := "SKIP  " + path + "\n       fixtureType=" + strconv.QuoteToASCII(tc.fixtureType) +
				" (this verifier handles challengeResponse and trustScoreComposition)\n\nsummary: 1 pass, 0 fail (1 fixtures)\n"
			if code != 0 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 0, stdout:\n%s", code, out, want)
			}
		})
	}
}

// TestFixtureTypeThatIsNotAStringOrNullIsAFixtureError: a fixtureType that
// is a number, a boolean, an array or an object fails the fixture when it
// loads, so before its verifierState is checked, with one line naming
// fixtureType. The cases are built from the valid fixture.
// ../python/test_verify.py builds the same cases and expects the same lines.
func TestFixtureTypeThatIsNotAStringOrNullIsAFixtureError(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	withType := func(text, value string) string {
		return strings.Replace(text, memberText(t, text, "fixtureType"), `"fixtureType": `+value, 1)
	}
	badState := strings.Replace(doc, memberText(t, doc, "verifierState"), `"verifierState": 0`, 1)

	cases := []struct{ name, doc, kind string }{
		{"5", withType(doc, "5"), "a number"},
		{"0", withType(doc, "0"), "a number"},
		{"true", withType(doc, "true"), "a boolean"},
		{"false", withType(doc, "false"), "a boolean"},
		{"[]", withType(doc, "[]"), "an array"},
		{`["challengeResponse"]`, withType(doc, `["challengeResponse"]`), "an array"},
		{"{}", withType(doc, "{}"), "an object"},
		{"5 and verifierState 0", withType(badState, "5"), "a number"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			if want := failBlock(path, "fixture error: fixtureType: "+tc.kind+", not a string"); code != 1 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
			}
		})
	}
}

// TestFixtureValueHoldingALineFeedStaysOnOneLine: a bound publicKeyHex, a
// repeated member name, a reasonContains and a fixtureType that each hold a
// line feed are written escaped, so the output holds no line the value
// started. A bound publicKeyHex is cut to its first 16 characters before it
// is escaped. ../python/test_verify.py builds the same cases and expects the
// same lines.
func TestFixtureValueHoldingALineFeedStaysOnOneLine(t *testing.T) {
	raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/challenge-response-valid.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	const forged = `"\nPASS  forged \u00e90123456789"`
	replaced := func(from, to string) string {
		t.Helper()
		if !strings.Contains(doc, from) {
			t.Fatalf("the fixture does not write %s", from)
		}
		return strings.Replace(doc, from, to, 1)
	}
	var fixture Fixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	pub, err := base64.RawStdEncoding.DecodeString(fixture.ChallengeResponse.Response.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	// withBound is doc with the bound entry's publicKeyHex, the first one
	// after agentBindings, written as value.
	withBound := func(value string) string {
		t.Helper()
		before, after, ok := strings.Cut(doc, `"agentBindings"`)
		key := `"publicKeyHex": "` + hex.EncodeToString(pub) + `"`
		if !ok || !strings.Contains(after, key) {
			t.Fatalf("the fixture does not write %s under agentBindings", key)
		}
		return before + `"agentBindings"` + strings.Replace(after, key, `"publicKeyHex": `+value, 1)
	}
	mismatch := fmt.Sprintf(`response.publicKey does not match bound key for agentDid "%s" (got "%s"..., bound is "\nPASS  forged \u00e90"...)`,
		fixture.ChallengeResponse.Challenge.AgentDID, hex.EncodeToString(pub)[:16])
	expect := func(expected string) string {
		return replaced(`"verifyResult": "ACCEPT"`, expected)
	}

	cases := []struct {
		name, doc string
		lines     []string // the block, with %s for the path
	}{
		{"bound publicKeyHex", withBound(forged), []string{
			"FAIL  %s", "       expected: ACCEPT", "       observed: REJECT[UNTRUSTED_KEY: " + mismatch + "]"}},
		{"repeated member name", appendMember(t, appendMember(t, doc, forged+`: 1`), forged+`: 2`), []string{
			"FAIL  %s", `       parse error: "\nPASS  forged \u00e90123456789": duplicate member name`}},
		{"reasonContains", strings.Replace(withBound(`"abc"`), `"verifyResult": "ACCEPT"`,
			`"verifyResult": "REJECT", "reasonContains": `+forged, 1), []string{
			"FAIL  %s", `       expected reason to contain: "\nPASS  forged \u00e90123456789"`,
			fmt.Sprintf(`       observed reason: response.publicKey does not match bound key for agentDid "%s" (got "%s"..., bound is "abc"...)`,
				fixture.ChallengeResponse.Challenge.AgentDID, hex.EncodeToString(pub)[:16])}},
		{"fixtureType", strings.Replace(expect(`"verifyResult": "ACCEPT"`), memberText(t, doc, "fixtureType"), `"fixtureType": `+forged, 1), []string{
			"SKIP  %s", `       fixtureType="\nPASS  forged \u00e90123456789" (this verifier handles challengeResponse and trustScoreComposition)`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, _, out := runText(t, tc.doc)
			block, _, _ := strings.Cut(out, "\n\nsummary: ")
			if want := fmt.Sprintf(strings.Join(tc.lines, "\n"), path); block != want {
				t.Errorf("stdout:\n%s\nwant the block:\n%s", out, want)
			}
		})
	}
}

// TestExpectedCompositionThatContradictsTheVerdictFails: a
// trustScoreComposition fixture whose expected.composition contradicts the
// verdict fails, although its verifyResult, score and includedWeight match: a
// scoreStatus other than measured for MEASURED or unscored for UNSCORED, a
// missing or null one included, and an unscoredReason on a MEASURED fixture.
// The cases are built from the measured fixture at the threshold and the
// unscored fixture. ../python/test_verify.py builds the same cases and
// expects the same lines.
func TestExpectedCompositionThatContradictsTheVerdictFails(t *testing.T) {
	const measuredStatus, unscoredStatus = `"scoreStatus": "measured"`, `"scoreStatus": "unscored"`
	// edit is the shipped fixture name with its one occurrence of old
	// replaced by new.
	edit := func(name, old, new string) string {
		raw, err := fs.ReadFile(aipconformance.Fixtures, embeddedFixtureDir+"/"+name)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(raw), old); n != 1 {
			t.Fatalf("%s writes %s %d times, want once", name, old, n)
		}
		return strings.Replace(string(raw), old, new, 1)
	}
	const measured, unscored = "trust-score-measured-at-included-weight-0.50.json", "trust-score-unscored-zero-event-agent.json"
	const measuredObserved = "MEASURED[score=0.6600 includedWeight=0.5000]"
	const unscoredObserved = "UNSCORED[score=null unscoredReason=insufficient_data includedWeight=0.3000]"

	cases := []struct{ name, doc, expected, observed string }{
		{"measured fixture with scoreStatus unscored", edit(measured, measuredStatus, unscoredStatus),
			"MEASURED [scoreStatus=unscored score=0.6600 includedWeight=0.5000]", measuredObserved},
		{"measured fixture with scoreStatus MEASURED", edit(measured, measuredStatus, `"scoreStatus": "MEASURED"`),
			"MEASURED [scoreStatus=MEASURED score=0.6600 includedWeight=0.5000]", measuredObserved},
		{"measured fixture with scoreStatus null", edit(measured, measuredStatus, `"scoreStatus": null`),
			"MEASURED [scoreStatus= score=0.6600 includedWeight=0.5000]", measuredObserved},
		{"measured fixture with no scoreStatus", edit(measured, measuredStatus+",", ""),
			"MEASURED [scoreStatus= score=0.6600 includedWeight=0.5000]", measuredObserved},
		{"measured fixture with an unscoredReason", edit(measured, measuredStatus, measuredStatus+`, "unscoredReason": "insufficient_data"`),
			"MEASURED [scoreStatus=measured score=0.6600 includedWeight=0.5000 unscoredReason=insufficient_data]", measuredObserved},
		{"unscored fixture with scoreStatus measured", edit(unscored, unscoredStatus, measuredStatus),
			"UNSCORED [scoreStatus=measured score=null includedWeight=0.3000 unscoredReason=insufficient_data]", unscoredObserved},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, code, out := runText(t, tc.doc)
			want := failBlock(path, "expected: "+tc.expected+"\n       observed: "+tc.observed)
			if code != 1 || out != want {
				t.Errorf("exit %d, stdout:\n%s\nwant exit 1, stdout:\n%s", code, out, want)
			}
		})
	}
}

// loadErrorLines is the line both verifiers print for each fixture under
// fixtures/load-errors/; ../python/test_verify.py holds the same lines.
var loadErrorLines = map[string]string{
	"challenge-response-repeated-challenge.json":       `parse error: "challengeResponse.challenge": duplicate member name`,
	"challenge-response-repeated-response.json":        `parse error: "challengeResponse.response": duplicate member name`,
	"verifier-state-agent-bindings-not-an-array.json":  "fixture error: verifierState.agentBindings: an object, not an array",
	"verifier-state-seen-nonces-not-an-array.json":     "fixture error: verifierState.seenNonces: a number, not an array",
	"verifier-state-trusted-issuers-not-an-array.json": "fixture error: verifierState.trustedIssuers: a string, not an array",
}

// TestLoadErrorFixturesFailToLoad runs the verifier over fixtures/load-errors/,
// the fixtures MANIFEST.sha256 pins that no conforming verifier loads: each
// fails with its line in loadErrorLines, and the run exits 1.
func TestLoadErrorFixturesFailToLoad(t *testing.T) {
	dir := filepath.Join("..", "..", "fixtures", "load-errors")
	names, err := fs.Glob(os.DirFS(dir), "*.json")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	listed := make([]string, 0, len(loadErrorLines))
	for name := range loadErrorLines {
		listed = append(listed, name)
	}
	sort.Strings(listed)
	if strings.Join(names, ",") != strings.Join(listed, ",") {
		t.Fatalf("fixtures/load-errors holds %v, loadErrorLines lists %v", names, listed)
	}
	var want strings.Builder
	for _, name := range names {
		want.WriteString("FAIL  " + filepath.Join(dir, name) + "\n       " + loadErrorLines[name] + "\n")
	}
	fmt.Fprintf(&want, "\nsummary: 0 pass, %d fail (%d fixtures)\n", len(names), len(names))
	var stdout, stderr bytes.Buffer
	if code := run([]string{dir}, &stdout, &stderr); code != 1 || stdout.String() != want.String() || stderr.Len() != 0 {
		t.Errorf("exit %d, stdout:\n%s\nstderr:\n%s\nwant exit 1, stdout:\n%s", code, &stdout, &stderr, want.String())
	}
}

// TestScoreRoundingTable: a composite on a rounding tie is rounded once, to
// four decimals, the tie going away from zero, in exact decimal arithmetic,
// so both verifiers publish the same score for the same factor values. The
// table of pinned scores is ../testdata/trust-score-rounding.json, which
// ../python/test_verify.py reads too. Each case is run as a fixture twice: with its pinned
// expectation, which passes with the pinned observed text, and with
// rejectedScore as the expected score, which fails with the same observed
// text. Before the rule was written down, the Go verifier rounded a binary
// floating-point composite half away from zero and the Python verifier
// half to even, and the two disagreed on the 0.49985 and 0.66765 cases.
func TestScoreRoundingTable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "trust-score-rounding.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Cases []struct {
			Name                  string          `json:"name"`
			Expected              json.RawMessage `json:"expected"`
			Observed              string          `json:"observed"`
			RejectedScore         json.RawMessage `json:"rejectedScore"`
			TrustScoreComposition json.RawMessage `json:"trustScoreComposition"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	if len(table.Cases) == 0 {
		t.Fatal("the table holds no case")
	}
	fixture := func(expected, payload json.RawMessage) string {
		return `{"name": "score-rounding", "fixtureType": "trustScoreComposition", "expected": ` +
			string(expected) + `, "trustScoreComposition": ` + string(payload) + "}\n"
	}
	for _, c := range table.Cases {
		t.Run(c.Name, func(t *testing.T) {
			observed := "\n       observed: " + c.Observed + "\n\nsummary: "
			path, code, out := runText(t, fixture(c.Expected, c.TrustScoreComposition))
			if code != 0 || !strings.HasPrefix(out, "PASS  "+path+"\n") || !strings.HasSuffix(out, observed+"1 pass, 0 fail (1 fixtures)\n") {
				t.Errorf("with the pinned expectation: exit %d, stdout:\n%s\nwant exit 0 and a PASS block observing %s", code, out, c.Observed)
			}

			var expected map[string]json.RawMessage
			if err := json.Unmarshal(c.Expected, &expected); err != nil {
				t.Fatal(err)
			}
			var composition map[string]json.RawMessage
			if err := json.Unmarshal(expected["composition"], &composition); err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(composition["score"], c.RejectedScore) || len(c.RejectedScore) == 0 {
				t.Fatalf("rejectedScore %s is missing or is the pinned score", c.RejectedScore)
			}
			composition["score"] = c.RejectedScore
			if expected["composition"], err = json.Marshal(composition); err != nil {
				t.Fatal(err)
			}
			rejected, err := json.Marshal(expected)
			if err != nil {
				t.Fatal(err)
			}
			path, code, out = runText(t, fixture(rejected, c.TrustScoreComposition))
			if code != 1 || !strings.HasPrefix(out, "FAIL  "+path+"\n") || !strings.HasSuffix(out, observed+"0 pass, 1 fail (1 fixtures)\n") {
				t.Errorf("with expected score %s: exit %d, stdout:\n%s\nwant exit 1 and a FAIL block observing %s", c.RejectedScore, code, out, c.Observed)
			}
		})
	}
}

// TestRound4: round4 gives a value in ten-thousandths to the nearest whole
// one, a tie going away from zero, and fixed4 writes that with four
// decimals. ../python/test_verify.py pins the same values.
func TestRound4(t *testing.T) {
	for _, c := range []struct {
		value string // a decimal, read exactly
		want  string
	}{
		{"0.49985", "0.4999"},
		{"0.49975", "0.4998"},
		{"0.499849999999999999999", "0.4998"},
		{"0.49995", "0.5000"},
		{"0.99995", "1.0000"},
		{"0.00005", "0.0001"},
		{"0.00004", "0.0000"},
		{"0", "0.0000"},
		{"-0.00004", "0.0000"},
		{"-0.49985", "-0.4999"},
		{"12.34565", "12.3457"},
		{"1/3", "0.3333"},
		{"2/3", "0.6667"},
	} {
		v, ok := new(big.Rat).SetString(c.value)
		if !ok {
			t.Fatalf("%s is not a number", c.value)
		}
		if got := fixed4(round4(v)); got != c.want {
			t.Errorf("fixed4(round4(%s)) = %s, want %s", c.value, got, c.want)
		}
	}
	// A JSON number is read as the decimal it writes, not as the binary
	// fraction nearest it, which for 0.30005 lies below the tie.
	if got := fixed4(round4(decimalValue(0.30005))); got != "0.3001" {
		t.Errorf("fixed4(round4(decimalValue(0.30005))) = %s, want 0.3001", got)
	}
}
