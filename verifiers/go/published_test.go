package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// prePublicationVersion is what proxy.golang.org answers for @latest and
// @main on github.com/opena2a-standards/aip-conformance/verifiers/go
// (measured 2026-10-18): the pseudo-version of the last commit at which
// verifiers/go/go.mod existed. That go.mod, prePublicationGoMod, declares
// the module path of the repository's former home. The go command resolves
// the longest module path first, so a lookup it answers with this version
// stops the run on the path mismatch before the root module is tried.
const (
	prePublicationVersion = "v0.0.0-20261017184837-d071466a3799"
	prePublicationInfo    = `{"Version":"v0.0.0-20261017184837-d071466a3799","Time":"2026-10-17T18:48:37Z"}`
	prePublicationGoMod   = "module github.com/opena2a-org/aip-conformance/verifiers/go\n\ngo 1.22.0\n"
)

// publishedRepository stands in for the GitHub repository with this checkout's
// HEAD as its main branch. Like the GitHub repository it holds no tag. See
// stagePublishedRepository.
type publishedRepository struct {
	tmp      string   // the temporary directory everything below lives in
	work     string   // an empty directory outside any module, the user's cwd
	modcache string   // the GOMODCACHE in env
	env      []string // go command environment resolving publishedModule from the bare repository
}

// stagePublishedRepository creates a bare repository whose main branch is
// HEAD of the checkout at ../.. (the test binary runs with verifiers/go as
// its working directory), with the history the checkout has and no tag, and
// returns an environment in which the go command resolves publishedModule
// from it: GOPROXY=direct makes the go command resolve modules from version
// control, and a git url.<base>.insteadOf rule in a private git
// configuration points https://github.com/opena2a-standards/aip-conformance
// at the bare repository. The go command then does what it does for a user,
// offline: it tries the module paths from .../verifiers/go up to the
// repository root and settles on the one whose go.mod it finds, resolves the
// revision, builds the module zip from the commit's tracked files, and runs
// the verifier over the fixtures embedded in that zip. A checkout-local
// `go run .` exercises none of those steps.
//
// The staged history is the committed one; uncommitted changes are not in
// it. Tests that stage the repository need git and go on PATH and skip under
// -short.
func stagePublishedRepository(t *testing.T) *publishedRepository {
	t.Helper()
	return stagePublishedRepositoryFrom(t, filepath.Join("..", ".."))
}

// stagePublishedRepositoryFrom is stagePublishedRepository for the checkout
// at the path checkout.
func stagePublishedRepositoryFrom(t *testing.T, checkout string) *publishedRepository {
	t.Helper()
	skipUnlessStaging(t)

	tmp := t.TempDir()
	bare := filepath.Join(tmp, "aip.git")
	gitconfig := filepath.Join(tmp, "gitconfig")
	repo := &publishedRepository{
		tmp:      tmp,
		work:     filepath.Join(tmp, "work"),
		modcache: filepath.Join(tmp, "modcache"),
	}
	if err := os.MkdirAll(repo.work, 0o750); err != nil {
		t.Fatal(err)
	}

	// git rewrites the GitHub URL the go command derives from the module path
	// to the bare repository; GIT_CONFIG_GLOBAL and GIT_CONFIG_NOSYSTEM keep
	// the user's own git configuration out of the run.
	rule := fmt.Sprintf("[url %q]\n\tinsteadOf = https://%s\n", fileURL(bare), publishedModule)
	if err := os.WriteFile(gitconfig, []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	repo.env = append(os.Environ(),
		"GIT_CONFIG_GLOBAL="+gitconfig,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GO111MODULE=on",
		"GOENV=off",
		"GOWORK=off",
		"GOTOOLCHAIN=local",
		"GOPROXY=direct",
		"GOSUMDB=off",
		// A fresh module cache forces the fetch; -modcacherw leaves it
		// writable so the temporary directory can be removed.
		"GOFLAGS=-modcacherw",
		"GOPATH="+filepath.Join(tmp, "gopath"),
		"GOMODCACHE="+repo.modcache,
	)
	bareEnv := append(slices.Clone(repo.env), "GIT_DIR="+bare)

	cmd := exec.Command("git", "init", "--quiet", "--bare")
	cmd.Env = bareEnv
	mustSucceed(t, cmd)
	// The fetch runs in the checkout and names it ".", which keeps the path
	// off the command line (gosec G204). --update-shallow takes HEAD from a
	// shallow checkout, such as a `git clone --depth=1`, and makes the bare
	// repository shallow too. Without it git rejects refs/heads/main from a
	// shallow checkout ("shallow roots are not allowed to be updated") and
	// still exits 0, which leaves the bare repository without a main.
	cmd = exec.Command("git", "fetch", "--quiet", "--no-tags", "--update-shallow", ".", "HEAD:refs/heads/main")
	cmd.Dir = checkout
	cmd.Env = bareEnv
	mustSucceed(t, cmd)
	cmd = exec.Command("git", "symbolic-ref", "HEAD", "refs/heads/main")
	cmd.Env = bareEnv
	mustSucceed(t, cmd)
	return repo
}

// repositoryEnv names the variables git sets when it runs a hook; each would
// point a git command at another repository than the one in its directory.
var repositoryEnv = []string{
	"GIT_DIR",
	"GIT_WORK_TREE",
	"GIT_INDEX_FILE",
	"GIT_OBJECT_DIRECTORY",
	"GIT_ALTERNATE_OBJECT_DIRECTORIES",
	"GIT_COMMON_DIR",
}

// plainGitEnv returns the environment for a git command that reads the
// repository in its working directory and no user or system configuration.
// The fixed identity and date make the commits of a throwaway repository
// reproducible.
func plainGitEnv() []string {
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains(repositoryEnv, name)
	})
	return append(env,
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=published test",
		"GIT_AUTHOR_EMAIL=published-test@example.invalid",
		"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z",
		"GIT_COMMITTER_NAME=published test",
		"GIT_COMMITTER_EMAIL=published-test@example.invalid",
		"GIT_COMMITTER_DATE=2026-01-01T00:00:00Z",
	)
}

// commitInHistory returns nil when the repository at dir holds commit in the
// history of its HEAD, and otherwise an error that says what is missing: the
// go command can run the README's first command from a copy of the
// repository only when that copy reaches the commit the command names. The
// commit reaches git on standard input, which keeps it off the command line
// (gosec G204).
func commitInHistory(dir, commit string) error {
	if !fullCommitID.MatchString(commit) {
		return fmt.Errorf("%q is not a full commit id", commit)
	}
	var stderr strings.Builder
	cmd := exec.Command("git", "cat-file", "--batch-check")
	cmd.Dir = dir
	cmd.Env = plainGitEnv()
	cmd.Stdin = strings.NewReader(commit + "^{commit}\n")
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("git cat-file --batch-check: %v\n%s", err, &stderr)
	}
	if !strings.HasPrefix(string(out), commit+" commit ") {
		cmd = exec.Command("git", "rev-parse", "--is-shallow-repository")
		cmd.Dir = dir
		cmd.Env = plainGitEnv()
		if shallow, err := cmd.Output(); err == nil && strings.TrimSpace(string(shallow)) == "true" {
			return fmt.Errorf("commit %s is not in this clone, which is shallow: fetch the history (`git fetch --unshallow`, or fetch-depth: 0 in a workflow checkout) and run the tests again", commit)
		}
		return fmt.Errorf("commit %s is not in this clone: name a commit of main, or fetch main and run the tests again", commit)
	}
	// Commits the named commit reaches and HEAD does not: none when HEAD's
	// history holds the commit.
	stderr.Reset()
	cmd = exec.Command("git", "rev-list", "--count", "--stdin")
	cmd.Dir = dir
	cmd.Env = plainGitEnv()
	cmd.Stdin = strings.NewReader(commit + "\n^HEAD\n")
	cmd.Stderr = &stderr
	out, err = cmd.Output()
	if err != nil {
		return fmt.Errorf("git rev-list --count --stdin: %v\n%s", err, &stderr)
	}
	if strings.TrimSpace(string(out)) != "0" {
		return fmt.Errorf("commit %s is in this clone but not in the history of HEAD: name a commit of main that HEAD descends from", commit)
	}
	return nil
}

// requirePublishedCommit fails the test when the checkout at ../.. does not
// hold publishedCommit in the history of HEAD. A test that runs the README's
// first command calls it first: without the commit the command cannot run,
// and a test that passed or skipped then would report a command nobody ran.
func requirePublishedCommit(t *testing.T) {
	t.Helper()
	if err := commitInHistory(filepath.Join("..", ".."), publishedCommit); err != nil {
		t.Fatalf("cannot run the README's first command: %v", err)
	}
}

// publishedFixtureNames returns the sorted basenames of fixtures/*.json at
// publishedCommit, the set a run of the README's first command verifies. It
// is the checkout's set until a fixture is added after that commit.
func publishedFixtureNames(t *testing.T) []string {
	t.Helper()
	cmd := exec.Command("git", "ls-tree", "--name-only", publishedCommit, embeddedFixtureDir+"/")
	cmd.Dir = filepath.Join("..", "..")
	cmd.Env = plainGitEnv()
	var names []string
	for _, line := range strings.Split(mustSucceed(t, cmd), "\n") {
		if name, ok := strings.CutPrefix(line, embeddedFixtureDir+"/"); ok && strings.HasSuffix(name, ".json") {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		t.Fatalf("no %s/*.json files at commit %s", embeddedFixtureDir, publishedCommit)
	}
	slices.Sort(names)
	return names
}

// skipUnlessStaging skips a test that stages the repository when it runs
// under -short or when git or go is not on PATH.
func skipUnlessStaging(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("fetches, builds and runs the module through the go command; skipped with -short")
	}
	for _, tool := range []string{"git", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not on PATH: %v", tool, err)
		}
	}
}

// fileURL returns the file:// URL of an absolute path.
func fileURL(path string) string {
	u := "file://" + filepath.ToSlash(path)
	if !strings.HasPrefix(u, "file:///") {
		u = "file:///" + filepath.ToSlash(path)
	}
	return u
}

// run executes cmd from the user's working directory with env and returns
// its standard output, standard error and error.
func (r *publishedRepository) run(cmd *exec.Cmd, env []string) (stdout, stderr string, err error) {
	var out, errOut strings.Builder
	cmd.Dir = r.work
	cmd.Env = env
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	err = cmd.Run()
	return out.String(), errOut.String(), err
}

// assertPublishedRun checks a run of the README's first command: the go
// command fetched the module root at publishedVersion, the version it derives
// from publishedCommit, and no module under verifiers/ (the verifier is a
// package of the root module, not a module of its own), the first output line
// names that version, every fixtures/*.json file of that commit has a PASS
// line, and the summary counts them all.
func assertPublishedRun(t *testing.T, stdout, stderr string) {
	t.Helper()
	names := publishedFixtureNames(t)
	first, _, _ := strings.Cut(stdout, "\n")
	if want := fmt.Sprintf("fixtures: %d embedded in %s %s", len(names), publishedModule, publishedVersion); first != want {
		t.Errorf("first line %q, want %q: publishedVersion is the version the go command derives from commit %s",
			first, want, publishedCommit)
	}
	download := fmt.Sprintf("go: downloading %s %s\n", publishedModule, publishedVersion)
	if !strings.Contains(stderr, download) {
		t.Errorf("stderr lacks %q:\n%s", strings.TrimSpace(download), stderr)
	}
	if nested := "go: downloading " + publishedModule + "/verifiers"; strings.Contains(stderr, nested) {
		t.Errorf("stderr reports a module under verifiers/:\n%s", stderr)
	}
	for _, name := range names {
		if !strings.Contains(stdout, "PASS  "+embeddedFixtureDir+"/"+name+"\n") {
			t.Errorf("no PASS line for embedded %s in:\n%s", name, stdout)
		}
	}
	summary := fmt.Sprintf("summary: %d pass, 0 fail (%d fixtures)", len(names), len(names))
	if !strings.Contains(stdout, summary) {
		t.Errorf("missing %q in:\n%s", summary, stdout)
	}
}

// TestPublishedCommandRunsAtTheCommitTheReadmeNames runs the README's first
// command,
//
//	go run github.com/opena2a-standards/aip-conformance/verifiers/go@<publishedCommit>
//
// through the go command itself against the staged repository, offline. The
// staged repository has no tag, so the run shows that the command needs
// none. The test fails when the checkout does not hold publishedCommit, as a
// depth-1 clone does not. The run must report publishedVersion, the version
// the README's sample output names
// (TestReadmeFirstCommandIsThePublishedEntryPoint).
func TestPublishedCommandRunsAtTheCommitTheReadmeNames(t *testing.T) {
	skipUnlessStaging(t)
	requirePublishedCommit(t)
	repo := stagePublishedRepository(t)
	cmd := exec.Command("go", "run", publishedModule+"/verifiers/go@"+publishedCommit)
	stdout, stderr, err := repo.run(cmd, repo.env)
	if err != nil {
		t.Fatalf("%s: %v\nstdout:\n%s\nstderr:\n%s", strings.Join(cmd.Args, " "), err, stdout, stderr)
	}
	assertPublishedRun(t, stdout, stderr)
}

// TestPublishedCommitIsInTheHistoryOfThisCheckout fails when the checkout
// does not hold publishedCommit in the history of HEAD, as a depth-1 clone
// does not. It needs git alone and runs under -short, where the tests that
// run the command are skipped.
func TestPublishedCommitIsInTheHistoryOfThisCheckout(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git is not on PATH: %v", err)
	}
	requirePublishedCommit(t)
}

// TestVersionTagIsAnUnknownRevision runs the entry point at v0.3.0, the tag
// the README's first command used to name, against the staged repository.
// The module has no tag, so the go command answers "unknown revision" and
// runs nothing.
func TestVersionTagIsAnUnknownRevision(t *testing.T) {
	repo := stagePublishedRepository(t)
	cmd := exec.Command("go", "run", publishedModule+"/verifiers/go@v0.3.0")
	stdout, stderr, err := repo.run(cmd, repo.env)
	if err == nil {
		t.Fatalf("%s succeeded against a repository without tags:\nstdout:\n%s", strings.Join(cmd.Args, " "), stdout)
	}
	// The go command reports the tag under the longest module path it tried,
	// as "unknown revision verifiers/go/v0.3.0".
	if !strings.Contains(stderr, "unknown revision") || !strings.Contains(stderr, "v0.3.0") {
		t.Errorf("%s failed for another reason than an unknown revision v0.3.0:\n%s", strings.Join(cmd.Args, " "), stderr)
	}
	if stdout != "" {
		t.Errorf("%s verified fixtures before it failed:\n%s", strings.Join(cmd.Args, " "), stdout)
	}
}

// historyFixture is a throwaway repository for the commitInHistory tests:
// main holds the commits first and second, and the branch side holds a
// commit that main does not reach. shallow is a bare repository holding
// main at depth 1, the history a `git clone --depth=1` leaves.
type historyFixture struct {
	full, shallow       string
	first, second, side string
}

// stageHistoryFixture builds a historyFixture with empty commits. Every git
// command reads no user or system configuration.
func stageHistoryFixture(t *testing.T) historyFixture {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git is not on PATH: %v", err)
	}
	tmp := t.TempDir()
	fx := historyFixture{full: filepath.Join(tmp, "full"), shallow: filepath.Join(tmp, "shallow.git")}
	for _, dir := range []string{fx.full, fx.shallow} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	git := func(dir string, cmd *exec.Cmd) string {
		t.Helper()
		cmd.Dir = dir
		cmd.Env = plainGitEnv()
		return strings.TrimSpace(mustSucceed(t, cmd))
	}
	head := func() string {
		t.Helper()
		return git(fx.full, exec.Command("git", "rev-parse", "HEAD"))
	}
	git(fx.full, exec.Command("git", "init", "--quiet", "--object-format=sha1", "--initial-branch=main"))
	git(fx.full, exec.Command("git", "commit", "--quiet", "--allow-empty", "--no-gpg-sign", "--no-verify", "-m", "first"))
	fx.first = head()
	git(fx.full, exec.Command("git", "checkout", "--quiet", "-b", "side"))
	git(fx.full, exec.Command("git", "commit", "--quiet", "--allow-empty", "--no-gpg-sign", "--no-verify", "-m", "side"))
	fx.side = head()
	git(fx.full, exec.Command("git", "checkout", "--quiet", "main"))
	git(fx.full, exec.Command("git", "commit", "--quiet", "--allow-empty", "--no-gpg-sign", "--no-verify", "-m", "second"))
	fx.second = head()

	git(fx.shallow, exec.Command("git", "init", "--quiet", "--bare", "--object-format=sha1", "--initial-branch=main"))
	// As in stagePublishedRepositoryFrom, the fetch runs in the source and
	// names it "."; GIT_DIR points it at the bare repository.
	cmd := exec.Command("git", "fetch", "--quiet", "--no-tags", "--depth=1", ".", "HEAD:refs/heads/main")
	cmd.Dir = fx.full
	cmd.Env = append(plainGitEnv(), "GIT_DIR="+fx.shallow)
	mustSucceed(t, cmd)
	if got := git(fx.shallow, exec.Command("git", "rev-parse", "--is-shallow-repository")); got != "true" {
		t.Fatalf("git fetch --depth=1 left a repository that is not shallow: git rev-parse --is-shallow-repository printed %q", got)
	}
	return fx
}

// TestCommitInHistoryAcceptsACommitHeadDescendsFrom covers the passing
// cases: HEAD itself and an ancestor of HEAD, and HEAD of a shallow clone.
func TestCommitInHistoryAcceptsACommitHeadDescendsFrom(t *testing.T) {
	fx := stageHistoryFixture(t)
	for name, c := range map[string]struct{ dir, commit string }{
		"HEAD":                    {fx.full, fx.second},
		"ancestor of HEAD":        {fx.full, fx.first},
		"HEAD of a shallow clone": {fx.shallow, fx.second},
	} {
		if err := commitInHistory(c.dir, c.commit); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestCommitInHistoryFailsInACloneWithoutTheCommit covers the clone a
// depth-1 checkout leaves: it holds HEAD and not the commit before it, so
// commitInHistory returns an error, and the error says to fetch the history.
func TestCommitInHistoryFailsInACloneWithoutTheCommit(t *testing.T) {
	fx := stageHistoryFixture(t)
	err := commitInHistory(fx.shallow, fx.first)
	if err == nil {
		t.Fatalf("a depth-1 clone without commit %s is accepted", fx.first)
	}
	for _, want := range []string{fx.first, "shallow", "git fetch --unshallow"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// TestCommitInHistoryFailsOutsideTheHistoryOfHead covers a full clone: a
// commit on another branch, an id that names no commit and a revision that
// is not a full commit id are each an error, and none blames a shallow
// clone.
func TestCommitInHistoryFailsOutsideTheHistoryOfHead(t *testing.T) {
	fx := stageHistoryFixture(t)
	for name, c := range map[string]struct{ commit, want string }{
		"commit on another branch": {fx.side, "not in the history of HEAD"},
		"id that names no commit":  {strings.Repeat("0123456789", 4), "is not in this clone"},
		"abbreviated commit id":    {fx.first[:12], "is not a full commit id"},
		"branch name":              {"main", "is not a full commit id"},
		"tag name":                 {"v0.3.0", "is not a full commit id"},
	} {
		err := commitInHistory(fx.full, c.commit)
		if err == nil {
			t.Errorf("%s: %q is accepted", name, c.commit)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", name, err, c.want)
		}
		if strings.Contains(err.Error(), "shallow") {
			t.Errorf("%s: error %q blames a shallow clone in a full one", name, err)
		}
	}
}

// TestNamedCommitResolvesWhereLatestStopsOnThePrePublicationModule models
// the public module proxy. The proxy is the module cache's download
// directory, which has the proxy layout, filled by a direct run of the
// README's first command and then given what proxy.golang.org serves: on
// the root path, publishedCommit answered with its pseudo-version; on the
// verifiers/go path, @latest and the version list answered with
// prePublicationVersion, whose go.mod declares another module path, and no
// answer for publishedCommit, at which no go.mod exists under verifiers/go.
//
// Against that proxy, @latest fails the way it fails for a user, on the
// module path of the pre-publication module, while the README's first
// command, which names the commit, reaches the root module and runs.
func TestNamedCommitResolvesWhereLatestStopsOnThePrePublicationModule(t *testing.T) {
	skipUnlessStaging(t)
	requirePublishedCommit(t)
	repo := stagePublishedRepository(t)
	cmd := exec.Command("go", "run", publishedModule+"/verifiers/go@"+publishedCommit)
	stdout, stderr, err := repo.run(cmd, repo.env)
	if err != nil {
		t.Fatalf("%s: %v\nstdout:\n%s\nstderr:\n%s", strings.Join(cmd.Args, " "), err, stdout, stderr)
	}
	assertPublishedRun(t, stdout, stderr)

	proxy := filepath.Join(repo.modcache, "cache", "download")
	root := filepath.Join(proxy, filepath.FromSlash(publishedModule))
	nested := filepath.Join(root, "verifiers", "go")
	info := publishedInfo(t)
	writeProxyFile(t, filepath.Join(root, "@latest"), info)
	writeProxyFile(t, filepath.Join(root, "@v", "list"), "")
	writeProxyFile(t, filepath.Join(root, "@v", publishedCommit+".info"), info)
	writeProxyFile(t, filepath.Join(nested, "@latest"), prePublicationInfo)
	writeProxyFile(t, filepath.Join(nested, "@v", "list"), prePublicationVersion+"\n")
	writeProxyFile(t, filepath.Join(nested, "@v", prePublicationVersion+".info"), prePublicationInfo)
	writeProxyFile(t, filepath.Join(nested, "@v", prePublicationVersion+".mod"), prePublicationGoMod)
	writeProxyFile(t, filepath.Join(nested, "@v", prePublicationVersion+".zip"),
		moduleZip(t, publishedModule+"/verifiers/go@"+prePublicationVersion, map[string]string{
			"go.mod":    prePublicationGoMod,
			"verify.go": "package main\n\nfunc main() {}\n",
		}))

	// Each run starts from an empty module cache so nothing is served from
	// the cache the direct run filled; exec keeps the last value of a
	// repeated environment variable.
	proxyEnv := func(modcache string) []string {
		return append(slices.Clone(repo.env),
			"GOPROXY="+fileURL(proxy),
			"GOMODCACHE="+filepath.Join(repo.tmp, modcache),
		)
	}

	cmd = exec.Command("go", "run", publishedModule+"/verifiers/go@latest")
	stdout, stderr, err = repo.run(cmd, proxyEnv("modcache-latest"))
	if err == nil {
		t.Fatalf("%s succeeded against a proxy that answers @latest on verifiers/go with %s; the public proxy does not:\nstdout:\n%s",
			strings.Join(cmd.Args, " "), prePublicationVersion, stdout)
	}
	if want := "module declares its path as: github.com/opena2a-org/aip-conformance/verifiers/go"; !strings.Contains(stderr, want) {
		t.Errorf("%s failed for another reason than %q:\n%s", strings.Join(cmd.Args, " "), want, stderr)
	}

	cmd = exec.Command("go", "run", publishedModule+"/verifiers/go@"+publishedCommit)
	stdout, stderr, err = repo.run(cmd, proxyEnv("modcache-named"))
	if err != nil {
		t.Fatalf("%s: %v\nstdout:\n%s\nstderr:\n%s", strings.Join(cmd.Args, " "), err, stdout, stderr)
	}
	assertPublishedRun(t, stdout, stderr)
}

// publishedInfo returns what a module proxy answers for publishedCommit on
// the root module path: publishedVersion and the commit time that version
// holds.
func publishedInfo(t *testing.T) string {
	t.Helper()
	m := commitVersion.FindStringSubmatch(publishedVersion)
	if m == nil {
		t.Fatalf("publishedVersion %q is not v0.0.0-<commit time>-<twelve digits of the commit id>", publishedVersion)
	}
	when, err := time.Parse("20060102150405", m[1])
	if err != nil {
		t.Fatalf("publishedVersion %q holds no commit time: %v", publishedVersion, err)
	}
	return fmt.Sprintf(`{"Version":%q,"Time":%q}`, publishedVersion, when.UTC().Format(time.RFC3339))
}

// writeProxyFile writes content at path, creating its directory and
// replacing a file the go command left there read-only.
func writeProxyFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// moduleZip returns a module zip holding files under the module's
// <path>@<version>/ prefix. The pre-publication module's zip must hold Go
// source: the go command looks for the package in the longest module path
// first, and only a module that holds it is loaded as far as its go.mod.
func moduleZip(t *testing.T, prefix string, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range files {
		f, err := w.Create(prefix + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// mustSucceed runs cmd, fails the test when it exits non-zero, and returns
// its standard output.
func mustSucceed(t *testing.T, cmd *exec.Cmd) string {
	t.Helper()
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(cmd.Args, " "), err, &stderr)
	}
	return string(out)
}
