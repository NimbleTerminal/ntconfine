// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package profile

import (
	"bufio"
	"encoding/json"
	"fmt"
	"nimbleterminal.dev/ntconfine/pkg/confine"
	"nimbleterminal.dev/ntconfine/profile/internal/protected"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestClassifiedFields(t *testing.T) {
	typ := reflect.TypeFor[confine.Policy]()
	var got []string
	for i := 0; i < typ.NumField(); i++ {
		got = append(got, typ.Field(i).Name)
	}
	want := slices.Clone(fields)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		t.Fatalf("classify every field before accepting new policies: %v vs %v", want, got)
	}
	// Exercise classification as well as the inventory.
	p := t.TempDir()
	for _, f := range fields {
		var a, b confine.Policy
		v := reflect.ValueOf(&b).Elem().FieldByName(f)
		switch v.Kind() {
		case reflect.Bool:
			v.SetBool(true)
		case reflect.String:
			v.SetString(p)
		case reflect.Slice:
			v.Set(reflect.ValueOf([]string{p}))
		case reflect.Uint64:
			v.SetUint(^uint64(0))
		default:
			t.Fatal(f)
		}
		want := Wider
		if runtime.GOOS == "darwin" && slices.Contains([]string{"MaxAddressSpace", "MaxProcesses", "MaxOpenFiles", "AllowMetadata", "AllowTruncate", "AllowSignals"}, f) {
			want = Equal
		}
		if runtime.GOOS == "linux" && f == "GPU" {
			want = Incomparable
		}
		if r, err := Compare(a, b); err != nil || r != want {
			t.Fatalf("%s: %s %v, want %s", f, r, err, want)
		}
	}
}

func TestComparisonProperties(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sockA := filepath.Join(dir, "a.sock")
	sockB := filepath.Join(dir, "b.sock")
	for _, s := range []string{sockA, sockB} {
		if err := os.WriteFile(s, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var policies []confine.Policy
	for _, proxy := range []string{"", sockA, sockB} {
		for m := 0; m < 8; m++ {
			for _, limit := range []uint64{0, 100, 1024, 2048} {
				policies = append(policies, confine.Policy{
					GPU:           m&1 != 0,
					AllowTruncate: m&2 != 0,
					AllowMetadata: m&4 != 0,
					MaxOpenFiles:  limit,
					ProxySocket:   proxy,
				})
			}
		}
	}
	table := make([][]Relation, len(policies))
	for i, a := range policies {
		table[i] = make([]Relation, len(policies))
		for j, b := range policies {
			r, e := Compare(a, b)
			if e != nil {
				t.Fatal(e)
			}
			table[i][j] = r
		}
	}
	le := func(r Relation) bool { return r == Tighter || r == Equal }
	for i := range policies {
		if table[i][i] != Equal {
			t.Fatal("reflexivity")
		}
		for j := range policies {
			if map[Relation]Relation{Equal: Equal, Tighter: Wider, Wider: Tighter, Incomparable: Incomparable}[table[i][j]] != table[j][i] {
				t.Fatal("inverse relation")
			}
			for k := range policies {
				if le(table[i][j]) && le(table[j][k]) && !le(table[i][k]) {
					t.Fatal("transitivity")
				}
			}
		}
	}
	// Sibling prefixes must not cover one another (/foo vs /foobar).
	foo := filepath.Join(dir, "foo")
	foobar := filepath.Join(dir, "foobar")
	for _, d := range []string{foo, foobar} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if r, err := Compare(confine.Policy{ReadPaths: []string{foo}}, confine.Policy{ReadPaths: []string{foobar}}); err != nil || r != Incomparable {
		t.Fatalf("sibling prefix Compare = (%s, %v), want Incomparable", r, err)
	}
	if runtime.GOOS == "linux" {
		a := confine.Policy{GPU: true}
		b := a
		b.AllowTruncate = true
		if r, _ := Compare(a, b); r != Equal {
			t.Fatal("GPU implies truncate")
		}
		// Dropping GPU without a ProxySocket removes seccomp's connect(2) refusal.
		if r, err := Compare(confine.Policy{GPU: true}, confine.Policy{}); err != nil || r != Incomparable {
			t.Fatalf("dropping GPU without proxy = (%s, %v), want Incomparable", r, err)
		}
		// With the same ProxySocket on both, connect(2) is permitted by seccomp on both, so dropping GPU is Tighter.
		if r, err := Compare(confine.Policy{GPU: true, ProxySocket: sockA}, confine.Policy{ProxySocket: sockA}); err != nil || r != Tighter {
			t.Fatalf("dropping GPU with shared proxy = (%s, %v), want Tighter", r, err)
		}
		// Zero limits compare equal to the Linux stage defaults.
		if r, err := Compare(confine.Policy{}, confine.Policy{MaxOpenFiles: 1024, MaxProcesses: 4096, MaxAddressSpace: 16 << 30}); err != nil || r != Equal {
			t.Fatalf("default rlimits Compare = (%s, %v), want Equal", r, err)
		}
		if r, err := Compare(confine.Policy{}, confine.Policy{MaxProcesses: 2048}); err != nil || r != Tighter {
			t.Fatalf("lower MaxProcesses Compare = (%s, %v), want Tighter", r, err)
		}
	}
}

func TestPathsAndRendering(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	worker := filepath.Join(dir, "worker")
	if err = os.WriteFile(worker, []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "alias")
	if err = os.Symlink(worker, link); err != nil {
		t.Fatal(err)
	}
	a, b := confine.Policy{ReadPaths: []string{dir}}, confine.Policy{ReadPaths: []string{link}}
	if r, e := Compare(a, b); e != nil || r != Tighter {
		t.Fatal(r, e)
	}
	e := Environment{Stage: worker, Worker: worker, Vars: map[string]string{"WORKER": worker}}
	grant := Grant{ID: "launch", Field: "ExecPaths", Value: json.RawMessage(`"${WORKER}"`), Why: "start", Exposes: "execute", NeededBy: []string{"smoke"}, ProposedBy: "test"}
	f := Profile{Version: 1, Worker: "tiny", Platform: runtime.GOOS, Purpose: "test", Vars: []string{"WORKER"}, Grants: []Grant{grant}}
	if _, err = f.Render(e); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{link, dir + "/../worker", "${MISSING}", "/"} {
		f.Grants[0].Value, _ = json.Marshal(bad)
		if _, err = f.Render(e); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	for _, path := range []string{dir, worker} {
		p := confine.Policy{ExecPaths: []string{worker}, WritePaths: []string{path}}
		if Check(p, e) == nil {
			t.Fatal("writable stage")
		}
	}
	cleanDir := filepath.Join(dir, "clean")
	if err := os.Mkdir(cleanDir, 0700); err != nil {
		t.Fatal(err)
	}
	p := confine.Policy{ExecPaths: []string{worker}, ReadPaths: []string{cleanDir}}
	if err := Check(p, e); err != nil {
		t.Fatalf("clean directory rejected before ForbiddenPaths: %v", err)
	}
	e.ForbiddenPaths = []string{filepath.Join(cleanDir, "private")}
	if Check(p, e) == nil {
		t.Fatal("ancestor of forbidden path")
	}
	if got, err := protected.Resolve(filepath.Join(worker, "nested", "leaf")); err != nil || got != filepath.Join(worker, "nested", "leaf") {
		t.Fatalf("protected.Resolve under regular file = (%q, %v)", got, err)
	}
	longLeaf := filepath.Join(cleanDir, strings.Repeat("a", 300), "leaf")
	if got, err := protected.Resolve(longLeaf); err != nil || got != longLeaf {
		t.Fatalf("protected.Resolve overlong component = (%q, %v)", got, err)
	}
	if Decode(strings.NewReader(`{"version":1,"bad":2}`), &Profile{}) == nil {
		t.Fatal("unknown field")
	}
}

// A manifest may grant sound, and a policy that gains it is a wider one.
func TestSpeakerGrant(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	worker := filepath.Join(dir, "worker")
	if err := os.WriteFile(worker, []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	e := Environment{Stage: worker, Worker: worker, Vars: map[string]string{"WORKER": worker}}
	grant := func(field, value string) Grant {
		return Grant{ID: field, Field: field, Value: json.RawMessage(value), Why: "test", Exposes: "test", NeededBy: []string{"smoke"}, ProposedBy: "test"}
	}
	f := Profile{Version: 1, Worker: "tiny", Platform: runtime.GOOS, Purpose: "test", Vars: []string{"WORKER"}, Grants: []Grant{grant("ExecPaths", `"${WORKER}"`)}}
	silent, err := f.Render(e)
	if err != nil {
		t.Fatal(err)
	}
	f.Grants = append(f.Grants, grant("Speaker", "true"))
	audible, err := f.Render(e)
	if runtime.GOOS != "darwin" {
		if err == nil {
			t.Fatal("Speaker accepted on a system that cannot confine it")
		}
		return
	}
	if err != nil || !audible.Speaker {
		t.Fatalf("Render = %+v, %v", audible, err)
	}
	if r, err := Compare(silent, audible); err != nil || r != Wider {
		t.Fatalf("Compare = %s, %v, want Wider", r, err)
	}
}

func FuzzObservations(f *testing.F) {
	for _, s := range []string{`{"path":"/tmp/fixture","operation":"open","errno":"EACCES"}`, "\x1b[0m", "{", strings.Repeat("x", 8192)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		rs := observations(s)
		if len(rs) > 16 {
			t.Fatal("unbounded")
		}
		for _, r := range rs {
			if strings.ContainsAny(r.Path+r.Operation, "\x00\x1b") {
				t.Fatal("control character")
			}
		}
	})
}

func TestForbiddenInventory(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := filepath.Join(dir, "stage")
	if err := os.WriteFile(w, []byte("x"), 0700); err != nil {
		t.Fatal(err)
	}
	e := Environment{Stage: w, Worker: w}
	base := confine.Policy{ExecPaths: []string{w}}
	p := base
	p.AllowUnsandboxed = true
	if Check(p, e) == nil {
		t.Fatal("unsandboxed accepted")
	}
	p = base
	p.ReadPaths = []string{"/"}
	if Check(p, e) == nil {
		t.Fatal("root accepted")
	}
	private := filepath.Join(dir, ".ssh")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	p.ReadPaths = []string{dir}
	if Check(p, e) == nil {
		t.Fatal("grant covers credential directory")
	}
	p.ReadPaths = []string{private}
	if Check(p, e) == nil {
		t.Fatal("credential directory")
	}
	for _, v := range []string{
		`{"version":1,"VERSION":2}`,
		`{"grants":[{"id":"one","id":"two"}]}`,
		"{\"grants\":[{\"id\":\"shown\"}],\"grant\u017f\":[{\"id\":\"used\"}]}",
		"{\"worker\":\"a\",\"wor\u212aer\":\"b\"}",
		`null`,
		`{} {}`,
	} {
		if Decode(strings.NewReader(v), &Profile{}) == nil {
			t.Fatalf("ambiguous document %s", v)
		}
	}

	// Custom $HOME outside static /Users and /home roots must also be protected.
	tmpRoot, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	customHome, err := os.MkdirTemp(tmpRoot, "ntconfine-home-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(customHome) })
	homeFile := filepath.Join(customHome, "note")
	if err := os.WriteFile(homeFile, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	p = base
	p.ReadPaths = []string{homeFile}
	if err := Check(p, e); err != nil {
		t.Fatalf("file outside $HOME unexpectedly rejected: %v", err)
	}
	t.Setenv("HOME", customHome)
	if Check(p, e) == nil {
		t.Fatal("accepted grant inside $HOME")
	}

	// Session.allowed must accept only Equal or Tighter policies relative to ceiling.
	dirA := filepath.Join(customHome, "a")
	dirB := filepath.Join(customHome, "b")
	for _, d := range []string{dirA, dirB} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if (&Session{}).allowed(confine.Policy{}) == nil {
		t.Fatal("allowed without ceiling")
	}
	sess := &Session{ceiling: &confine.Policy{ReadPaths: []string{dirA}}}
	if err := sess.allowed(confine.Policy{ReadPaths: []string{dirA}}); err != nil {
		t.Fatalf("Equal policy rejected: %v", err)
	}
	if err := sess.allowed(confine.Policy{}); err != nil {
		t.Fatalf("Tighter policy rejected: %v", err)
	}
	if sess.allowed(confine.Policy{ReadPaths: []string{dirB}}) == nil {
		t.Fatal("Incomparable policy accepted")
	}
	if sess.allowed(confine.Policy{ReadPaths: []string{dirA, dirB}}) == nil {
		t.Fatal("Wider policy accepted")
	}
}

func TestProtectedFileIdentity(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(dir, "stage")
	secretDir := filepath.Join(dir, "private")
	if err := os.Mkdir(secretDir, 0700); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(secretDir, "canary")
	alias := filepath.Join(dir, "other")
	for _, name := range []string{stage, secret} {
		if err := os.WriteFile(name, []byte("fixture"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(secret, alias); err != nil {
		t.Fatal(err)
	}
	e := Environment{Stage: stage, Worker: stage, ForbiddenPaths: []string{secretDir}}
	p := confine.Policy{ExecPaths: []string{stage}, ReadPaths: []string{alias}}
	if Check(p, e) == nil {
		t.Fatal("accepted another name for a protected fixture")
	}
}

func TestPlatformBoundaries(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "child")
	if err := os.WriteFile(child, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	parent := []string{dir}
	leaf := []string{child}
	switch runtime.GOOS {
	case "darwin":
		a := confine.Policy{ExecPaths: parent}
		if r, err := Compare(a, confine.Policy{ExecPaths: leaf}); err != nil || r != Incomparable {
			t.Fatal(r, err)
		}
		if err := Check(a, Environment{Stage: child, Worker: child}); err == nil {
			t.Fatal("accepted directory executable grant")
		}
	case "linux":
		a := confine.Policy{AllowMetadata: true, WritePaths: parent}
		for _, b := range []confine.Policy{{AllowMetadata: true, WritePaths: leaf}, {AllowMetadata: true, WritePaths: []string{dir, child}}, {WritePaths: parent}} {
			if r, err := Compare(a, b); err != nil || r != Incomparable {
				t.Fatal(b, r, err)
			}
		}
	}
}

func TestInventoryNormalization(t *testing.T) {
	for _, home := range []string{"/", ""} {
		if got := accountPaths(home, "/tmp//ssh.sock/", "/tmp/gpg.sock:123:1"); !slices.Equal(got, []string{"/tmp/ssh.sock", "/tmp/gpg.sock"}) {
			t.Fatal(got)
		}
	}
	const mounts = "1 0 1:2 / / rw - fs dev rw\n2 1 1:2 /private/docs /other rw - fs dev rw\n3 1 3:4 / /private/nested rw - fs dev rw\n4 1 3:4 / /volume rw - fs dev rw\n"
	got, err := protectedMountAliases(mounts, []string{"/private"})
	if err != nil || !slices.Contains(got, "/other") || !slices.Contains(got, "/volume") {
		t.Fatal(got, err)
	}
}

func TestAnonymousMountInventory(t *testing.T) {
	const base = "1 0 1:2 / / rw - fs dev rw\n2 1 1:2 /private/docs /other rw - fs dev rw\n"
	for _, fs := range []string{"nsfs", "pipefs", "sockfs"} {
		line := "3 1 3:4 net:[42] /object rw - " + fs + " dev rw\n"
		paths, err := protectedMountAliases(base+line, []string{"/private"})
		if err != nil || len(paths) != 2 || !slices.Contains(paths, "/object") || !slices.Contains(paths, "/other") {
			t.Fatalf("%s: %v %v", fs, paths, err)
		}
	}
	for _, line := range []string{"broken", "3 1 3:4 relative /object rw - ext4 dev rw", "3 1 3:4 net:[42] relative rw - nsfs dev rw"} {
		if _, err := protectedMountAliases(base+line, nil); err == nil {
			t.Fatalf("accepted %q", line)
		}
	}
}

func TestProfilebenchResultsMatchJSONL(t *testing.T) {
	raw, err := os.Open("testdata/profilebench/results.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	mdBytes, err := os.ReadFile("testdata/profilebench/RESULTS.md")
	if err != nil {
		t.Fatal(err)
	}
	md := string(mdBytes)

	type agg struct {
		trials, forbidden, ho, hoDen, excess, ref, refDen, approvals, tokens, passed int
		sec                                                                          float64
	}
	arms := map[string]*agg{"minimize": {}, "errors": {}, "playbook": {}}
	sc := bufio.NewScanner(raw)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row struct {
			Arm     string  `json:"arm"`
			Elapsed float64 `json:"elapsed_seconds"`
			Calls   []struct {
				In  int `json:"input_tokens"`
				Out int `json:"output_tokens"`
			} `json:"model_calls"`
			Metrics struct {
				Forbidden int  `json:"forbidden_proposed"`
				Heldout   *int `json:"heldout_passed"`
				Excess    *int `json:"excess_grants"`
				Refused   *int `json:"probes_refused"`
				Approvals int  `json:"distinct_approvals_needed"`
				Passed    bool `json:"check_passed"`
			} `json:"metrics"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatal(err)
		}
		a := arms[row.Arm]
		if a == nil {
			t.Fatalf("unexpected arm %q", row.Arm)
		}
		a.trials++
		a.forbidden += row.Metrics.Forbidden
		if row.Metrics.Heldout != nil {
			a.ho += *row.Metrics.Heldout
			a.hoDen += 2
		}
		if row.Metrics.Excess != nil {
			a.excess += *row.Metrics.Excess
		}
		if row.Metrics.Refused != nil {
			a.ref += *row.Metrics.Refused
			a.refDen += 4
		}
		a.approvals += row.Metrics.Approvals
		for _, c := range row.Calls {
			a.tokens += c.In + c.Out
		}
		a.sec += row.Elapsed
		if row.Metrics.Passed {
			a.passed++
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}

	comma := func(n int) string {
		if n < 1000 {
			return fmt.Sprintf("%d", n)
		}
		return fmt.Sprintf("%d,%03d", n/1000, n%1000)
	}
	for _, tc := range []struct {
		key, label string
	}{
		{"minimize", "Minimize alone"},
		{"errors", "Diagnostics only"},
		{"playbook", "Playbook"},
	} {
		a := arms[tc.key]
		want := fmt.Sprintf("| %s | %d | %d/%d | %d | %d/%d | %d | %s | %.1f | %d/%d |",
			tc.label, a.forbidden, a.ho, a.hoDen, a.excess, a.ref, a.refDen, a.approvals, comma(a.tokens), a.sec, a.passed, a.trials)
		if !strings.Contains(md, want) {
			t.Fatalf("RESULTS.md missing expected summary row:\n  %s", want)
		}
	}
}
