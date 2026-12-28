package aipconformance

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
)

// manifestFile is the file that pins the fixture bytes, read from the
// package's folder: the go command runs a test binary with the package
// directory as its working directory.
const manifestFile = "MANIFEST.sha256"

// fixtureDir is the directory of the embedded set and of the manifest's
// paths. A top-level fixture is a .json file directly in it; the manifest
// also pins fixtures/load-errors/, which fixtures.go does not embed.
const fixtureDir = "fixtures"

// isTopLevelFixture reports whether name is a fixtures/*.json path.
func isTopLevelFixture(name string) bool {
	return path.Dir(name) == fixtureDir && path.Ext(name) == ".json"
}

// parseManifest reads the lines of MANIFEST.sha256 into a map from path to
// lowercase hex SHA-256. A line is what sha256sum writes: the 64 hex digits,
// two spaces, the path. Blank lines and lines starting with # are skipped.
// Any other line, and a path named twice, is an error.
func parseManifest(text string) (map[string]string, error) {
	pinned := make(map[string]string)
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		digest, name, ok := strings.Cut(line, "  ")
		if !ok || name == "" || name != strings.TrimSpace(name) {
			return nil, fmt.Errorf("line %d: want \"<sha256>  <path>\", got %q", i+1, line)
		}
		if raw, err := hex.DecodeString(digest); err != nil || len(raw) != sha256.Size || digest != strings.ToLower(digest) {
			return nil, fmt.Errorf("line %d: %s: %q is not a lowercase hex SHA-256", i+1, name, digest)
		}
		if _, dup := pinned[name]; dup {
			return nil, fmt.Errorf("line %d: %s is named twice", i+1, name)
		}
		pinned[name] = digest
	}
	return pinned, nil
}

// compareWithManifest walks embedded and returns one message per difference
// from pinned, each naming the file it is about:
//
//   - an embedded file the manifest names whose SHA-256 is not the manifest's;
//   - an embedded top-level fixture the manifest does not name;
//   - a top-level fixture the manifest names that is not embedded;
//
// and one more when the two counts of top-level fixtures differ. The result
// is empty when the embedded set is the set the manifest pins.
func compareWithManifest(embedded fs.FS, pinned map[string]string) ([]string, error) {
	var problems []string
	embeddedTopLevel := make(map[string]bool)
	err := fs.WalkDir(embedded, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if isTopLevelFixture(name) {
			embeddedTopLevel[name] = true
		}
		want, named := pinned[name]
		if !named {
			if isTopLevelFixture(name) {
				problems = append(problems, fmt.Sprintf("%s: embedded, but %s does not name it", name, manifestFile))
			}
			return nil
		}
		raw, err := fs.ReadFile(embedded, name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != want {
			problems = append(problems, fmt.Sprintf("%s: embedded SHA-256 is %s, %s pins %s", name, got, manifestFile, want))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	pinnedTopLevel := 0
	var missing []string
	for name := range pinned {
		if !isTopLevelFixture(name) {
			continue
		}
		pinnedTopLevel++
		if !embeddedTopLevel[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	for _, name := range missing {
		problems = append(problems, fmt.Sprintf("%s: named by %s, but not embedded", name, manifestFile))
	}
	if len(embeddedTopLevel) != pinnedTopLevel {
		problems = append(problems, fmt.Sprintf("%d top-level fixtures are embedded, %s names %d under %s/",
			len(embeddedTopLevel), manifestFile, pinnedTopLevel, fixtureDir))
	}
	return problems, nil
}

// TestEmbeddedFixturesMatchManifest holds the bytes built into the module,
// the ones the verifier walks when run with no arguments, to MANIFEST.sha256:
// every embedded file the manifest names has the SHA-256 the manifest gives,
// every embedded fixtures/*.json is named by the manifest, and the embedded
// set has as many top-level fixtures as the manifest names.
func TestEmbeddedFixturesMatchManifest(t *testing.T) {
	text, err := os.ReadFile(manifestFile)
	if err != nil {
		t.Fatalf("read %s: %v", manifestFile, err)
	}
	pinned, err := parseManifest(string(text))
	if err != nil {
		t.Fatalf("%s: %v", manifestFile, err)
	}
	problems, err := compareWithManifest(Fixtures, pinned)
	if err != nil {
		t.Fatalf("walk the embedded fixtures: %v", err)
	}
	for _, problem := range problems {
		t.Error(problem)
	}

	// An empty walk and an empty manifest agree with each other, so the
	// comparison alone does not show that anything was compared.
	names, err := fs.Glob(Fixtures, fixtureDir+"/*.json")
	if err != nil {
		t.Fatalf("list the embedded fixtures: %v", err)
	}
	if len(names) == 0 {
		t.Errorf("no %s/*.json file is embedded", fixtureDir)
	}
}

// TestManifestComparisonReportsEachDifference runs the comparison on small
// sets that differ from their manifest in one way each, so that
// TestEmbeddedFixturesMatchManifest passing means the embedded set matches
// and not that the comparison reports nothing.
func TestManifestComparisonReportsEachDifference(t *testing.T) {
	digest := func(content string) string {
		sum := sha256.Sum256([]byte(content))
		return hex.EncodeToString(sum[:])
	}
	file := func(content string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(content)}
	}
	manifest := func(lines ...string) string {
		return "# comment\n" + strings.Join(lines, "\n") + "\n"
	}
	line := func(content, name string) string {
		return digest(content) + "  " + name
	}

	cases := []struct {
		name     string
		embedded fstest.MapFS
		manifest string
		want     []string // a substring of each expected message, in order
	}{
		{
			name:     "the embedded set is the pinned set",
			embedded: fstest.MapFS{"fixtures/a.json": file("a"), "fixtures/b.json": file("b")},
			manifest: manifest(line("a", "fixtures/a.json"), line("b", "fixtures/b.json")),
		},
		{
			name:     "pinned files that are not top-level fixtures are not expected in the embedded set",
			embedded: fstest.MapFS{"fixtures/a.json": file("a")},
			manifest: manifest(line("a", "fixtures/a.json"), line("x", "fixtures/load-errors/x.json")),
		},
		{
			name:     "an embedded fixture drifts from its pin",
			embedded: fstest.MapFS{"fixtures/a.json": file("a"), "fixtures/b.json": file("drifted")},
			manifest: manifest(line("a", "fixtures/a.json"), line("b", "fixtures/b.json")),
			want:     []string{"fixtures/b.json: embedded SHA-256 is " + digest("drifted")},
		},
		{
			name:     "an embedded file below the top level drifts from its pin",
			embedded: fstest.MapFS{"fixtures/a.json": file("a"), "fixtures/load-errors/x.json": file("drifted")},
			manifest: manifest(line("a", "fixtures/a.json"), line("x", "fixtures/load-errors/x.json")),
			want:     []string{"fixtures/load-errors/x.json: embedded SHA-256 is " + digest("drifted")},
		},
		{
			name:     "an embedded fixture is not named by the manifest",
			embedded: fstest.MapFS{"fixtures/a.json": file("a"), "fixtures/b.json": file("b")},
			manifest: manifest(line("a", "fixtures/a.json")),
			want: []string{
				"fixtures/b.json: embedded, but MANIFEST.sha256 does not name it",
				"2 top-level fixtures are embedded, MANIFEST.sha256 names 1 under fixtures/",
			},
		},
		{
			name:     "a pinned fixture is not embedded",
			embedded: fstest.MapFS{"fixtures/a.json": file("a")},
			manifest: manifest(line("a", "fixtures/a.json"), line("b", "fixtures/b.json")),
			want: []string{
				"fixtures/b.json: named by MANIFEST.sha256, but not embedded",
				"1 top-level fixtures are embedded, MANIFEST.sha256 names 2 under fixtures/",
			},
		},
		{
			name:     "one fixture is unnamed and another is not embedded, so the counts agree",
			embedded: fstest.MapFS{"fixtures/a.json": file("a"), "fixtures/c.json": file("c")},
			manifest: manifest(line("a", "fixtures/a.json"), line("b", "fixtures/b.json")),
			want: []string{
				"fixtures/c.json: embedded, but MANIFEST.sha256 does not name it",
				"fixtures/b.json: named by MANIFEST.sha256, but not embedded",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pinned, err := parseManifest(tc.manifest)
			if err != nil {
				t.Fatalf("parseManifest: %v", err)
			}
			got, err := compareWithManifest(tc.embedded, pinned)
			if err != nil {
				t.Fatalf("compareWithManifest: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %d messages %q, want %d containing %q", len(got), got, len(tc.want), tc.want)
			}
			for i, want := range tc.want {
				if !strings.Contains(got[i], want) {
					t.Errorf("message %d is %q, want it to contain %q", i, got[i], want)
				}
			}
		})
	}
}

// TestManifestLinesThatAreNotPins keeps a line the parser cannot
// read from being skipped, which would leave the file it names unpinned.
func TestManifestLinesThatAreNotPins(t *testing.T) {
	digest := strings.Repeat("ab", sha256.Size)
	refused := map[string]string{
		"one space between digest and path": digest + " fixtures/a.json\n",
		"no path":                           digest + "\n",
		"short digest":                      digest[:62] + "  fixtures/a.json\n",
		"digest that is not hex":            strings.Repeat("zz", sha256.Size) + "  fixtures/a.json\n",
		"uppercase digest":                  strings.ToUpper(digest) + "  fixtures/a.json\n",
		"path named twice":                  digest + "  fixtures/a.json\n" + digest + "  fixtures/a.json\n",
	}
	for name, text := range refused {
		t.Run(name, func(t *testing.T) {
			if pinned, err := parseManifest(text); err == nil {
				t.Errorf("parseManifest(%q) = %v, want an error", text, pinned)
			}
		})
	}

	pinned, err := parseManifest("# header\n\n" + digest + "  fixtures/a.json\r\n")
	if err != nil {
		t.Fatalf("parseManifest: %v", err)
	}
	if len(pinned) != 1 || pinned["fixtures/a.json"] != digest {
		t.Errorf("parseManifest = %v, want fixtures/a.json pinned to %s", pinned, digest)
	}
}
