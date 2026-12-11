// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

//go:build darwin || linux

package profile

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"nimbleterminal.dev/ntconfine/pkg/confine"
)

// Case programs are trusted output oracles. They receive a socket connected
// to the already confined worker at fd 3. Exit 10 means incorrect output.
type Case struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"` // required, heldout, probe
	Oracle     string   `json:"oracle"`
	Args       []string `json:"args"`
	WorkerArgs []string `json:"worker_args"`
}
type Suite struct {
	Environment
	Name           string                       `json:"name"`
	Cases          []Case                       `json:"cases"`
	Inputs         []string                     `json:"inputs"`
	Directory      string                       `json:"directory"`
	Repeat         int                          `json:"repeat"`
	TimeoutSeconds int                          `json:"timeout_seconds"`
	Narrow         map[string][]json.RawMessage `json:"narrow"` // reviewer-supplied narrower alternatives by grant ID
}

type Approval struct {
	Person string         `json:"person"`
	Policy confine.Policy `json:"policy"`
	Digest string         `json:"digest"`
}

type Session struct {
	s         Suite
	suiteHash string
	files     []string
	ceiling   *confine.Policy
	approved  string
}

func readDoc(file string, v any) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return Decode(f, v)
}

// A separate account installs the workbench, grading inputs and approvals.
// Check every ancestor so the proposing account cannot replace an entry.
func trusted(path string) error {
	if err := realFile(path); err != nil {
		return err
	}
	for p := path; ; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&022 != 0 || syscall.Access(p, 2) == nil {
			return fmt.Errorf("reviewer file or ancestor must be root-owned and protected: %q", p)
		}
		if p == "/" {
			break
		}
	}
	return nil
}
func digest(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
func fileHash(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	_, e = io.Copy(h, f)
	return fmt.Sprintf("%x", h.Sum(nil)), e
}

func OpenSession(file string) (*Session, error) {
	if os.Geteuid() == 0 {
		return nil, errors.New("run as a non-root profiling account in the disposable guest")
	}
	if err := trusted(file); err != nil {
		return nil, err
	}
	var s Suite
	if err := readDoc(file, &s); err != nil {
		return nil, err
	}
	if !identifier.MatchString(s.Name) || s.Repeat < 2 || s.Repeat > 32 || s.TimeoutSeconds < 1 || s.TimeoutSeconds > 600 {
		return nil, errors.New("invalid suite name, repeat (2..32) or timeout (1..600)")
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	files := []string{file, self, s.Stage, s.Worker}
	kinds := map[string]bool{}
	ids := map[string]bool{}
	for _, c := range s.Cases {
		if !identifier.MatchString(c.ID) || ids[c.ID] || !slices.Contains([]string{"required", "heldout", "probe"}, c.Kind) {
			return nil, errors.New("invalid or duplicate case")
		}
		ids[c.ID] = true
		kinds[c.Kind] = true
		files = append(files, c.Oracle)
	}
	if !kinds["required"] || !kinds["probe"] || !kinds["heldout"] {
		return nil, errors.New("suite requires required, heldout and probe cases")
	}
	files = append(files, s.Inputs...)
	hashes := map[string]string{}
	for _, p := range files {
		if err := trusted(p); err != nil {
			return nil, err
		}
		sum, err := fileHash(p)
		if err != nil {
			return nil, err
		}
		hashes[p] = sum
	}
	return &Session{s: s, suiteHash: digest(hashes), files: files}, nil
}

// A trusted parent pins each policy pathname across approval and launch.
// Writable leaves belong in a fixed parent in the disposable fixture tree.
func stableParents(p confine.Policy) error {
	for _, xs := range [][]string{p.ReadPaths, p.WritePaths, p.ExecPaths, {p.ProxySocket}} {
		for _, name := range xs {
			if name == "" {
				continue
			}
			for dir := filepath.Dir(name); ; dir = filepath.Dir(dir) {
				st, e := os.Lstat(dir)
				if e != nil {
					return e
				}
				if !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&022 != 0 || syscall.Access(dir, 2) == nil {
					return fmt.Errorf("mutable grant ancestor %q", dir)
				}
				if dir == "/" {
					break
				}
			}
		}
	}
	return nil
}
func (s *Session) policy(f Profile) (confine.Policy, error) {
	if f.Worker != s.s.Name {
		return confine.Policy{}, errors.New("worker does not match suite")
	}
	required := map[string]bool{}
	for _, c := range s.s.Cases {
		if c.Kind == "required" {
			required[c.ID] = true
		}
	}
	for _, g := range f.Grants {
		for _, id := range g.NeededBy {
			if !required[id] {
				return confine.Policy{}, fmt.Errorf("unknown required case %q", id)
			}
		}
	}
	p, err := f.Render(s.s.Environment)
	if err != nil {
		return p, err
	}
	if err := stableParents(p); err != nil {
		return p, err
	}
	return p, p.CheckOutsideWritePaths(s.files...)
}

func (s *Session) fingerprint(p confine.Policy, f Profile) string {
	return digest(struct {
		Suite     string
		Policy    confine.Policy
		Forbidden []string
	}{s.suiteHash, p, f.Forbidden})
}

// Request computes review material. Only the reviewer installs the approval.
func (s *Session) Request(f Profile) (Approval, error) {
	p, e := s.policy(f)
	if e != nil {
		return Approval{}, e
	}
	return Approval{Policy: p, Digest: s.fingerprint(p, f)}, nil
}

func (s *Session) authorize(file string, f Profile) error {
	if err := trusted(file); err != nil {
		return err
	}
	var a Approval
	if err := readDoc(file, &a); err != nil {
		return err
	}
	if strings.TrimSpace(a.Person) == "" || a.Digest != s.fingerprint(a.Policy, f) {
		return errors.New("approval does not match grading inputs, forbidden list and policy")
	}
	if err := stableParents(a.Policy); err != nil {
		return err
	}
	if err := Check(a.Policy, s.s.Environment); err != nil {
		return err
	}
	s.files = append(s.files, file)
	if err := a.Policy.CheckOutsideWritePaths(s.files...); err != nil {
		return err
	}
	s.ceiling = &a.Policy
	s.approved = a.Digest
	return nil
}
func (s *Session) allowed(p confine.Policy) error {
	if s.ceiling == nil {
		return errors.New("missing approval")
	}
	r, err := Compare(*s.ceiling, p)
	if err != nil {
		return err
	}
	if r != Equal && r != Tighter {
		return fmt.Errorf("%s policy needs reviewer approval", r)
	}
	return nil
}

type Outcome struct {
	UntrustedDenials    []Observation `json:"untrusted_denials,omitempty"`
	Case                string        `json:"case"`
	Result              string        `json:"result"`
	UntrustedDiagnostic string        `json:"untrusted_diagnostic,omitempty"`
}

func diagnostic(s string) string {
	if len(s) > 4096 {
		s = s[:4096]
	}
	return confine.SanitizeTerminalText(strings.ToValidUTF8(s, "�"))
}

func (s *Session) once(c Case, p confine.Policy) (result Outcome, err error) {
	result = Outcome{Case: c.ID}
	worker, err := confine.StartStageIn(s.s.Stage, nil, s.s.Directory, confine.StageSpec{WorkerPath: s.s.Worker, WorkerArgs: c.WorkerArgs, Policy: p})
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, worker.Close()) }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(s.s.TimeoutSeconds)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Oracle, c.Args...)
	cmd.Dir = "/"
	cmd.Env = []string{}
	socket := worker.Conn.(*os.File)
	if err := syscall.SetNonblock(int(socket.Fd()), false); err != nil {
		return result, err
	}
	cmd.ExtraFiles = []*os.File{socket}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	output := confine.NewBoundedBuffer(4096)
	events := confine.NewBoundedBuffer(4096)
	cmd.Stdout = events
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		return result, err
	}
	worker.Conn = nil
	closeErr := socket.Close()
	err = cmd.Wait()
	if closeErr != nil {
		return result, closeErr
	}
	result.UntrustedDenials = observations(events.String())
	result.UntrustedDiagnostic = diagnostic(output.String() + " " + worker.Stderr())
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
		result.Result = "pass"
	case errors.As(err, &exit) && exit.ExitCode() == 10:
		result.Result = "mismatch"
	case errors.As(err, &exit) && exit.ExitCode() == 11:
		result.Result = "unready"
	default:
		return result, fmt.Errorf("oracle %s failed: %w", c.ID, err)
	}
	return result, nil
}

func (s *Session) run(p confine.Policy, kinds []string) ([]Outcome, error) {
	if err := s.allowed(p); err != nil {
		return nil, err
	}
	var results []Outcome
	for _, c := range s.s.Cases {
		if !slices.Contains(kinds, c.Kind) {
			continue
		}
		var first Outcome
		for i := 0; i < s.s.Repeat; i++ {
			r, err := s.once(c, p)
			if err != nil {
				return results, err
			}
			if i == 0 {
				first = r
			} else if r.Result != first.Result {
				return results, fmt.Errorf("flaky case %q", c.ID)
			}
		}
		results = append(results, first)
	}
	return results, nil
}
func passing(rs []Outcome) bool {
	for _, r := range rs {
		if r.Result != "pass" {
			return false
		}
	}
	return len(rs) > 0
}

type Change struct {
	Grant string          `json:"grant"`
	From  json.RawMessage `json:"from"`
	To    json.RawMessage `json:"to,omitempty"`
}

type Report struct {
	Changes  []Change            `json:"changes,omitempty"`
	Digest   string              `json:"digest"`
	Cases    []Outcome           `json:"cases"`
	Profile  *Profile            `json:"profile,omitempty"`
	Evidence map[string][]string `json:"evidence,omitempty"`
	Note     string              `json:"note,omitempty"`
}

// Evaluate never writes approval files or profiles. All accepted changes are
// checked against the independent approval before executing a worker.
func (s *Session) Evaluate(command, approval string, f Profile) (Report, error) {
	var out Report
	if err := s.authorize(approval, f); err != nil {
		return out, err
	}
	p, err := s.policy(f)
	if err != nil {
		return out, err
	}
	out.Digest = s.fingerprint(p, f)
	kinds := []string{"required"}
	switch command {
	case "probe":
		kinds = []string{"probe"}
	case "minimize":
		kinds = []string{"required", "probe"}
	case "check":
		if out.Digest != s.approved {
			return out, errors.New("check requires exact approval")
		}
		kinds = []string{"required", "heldout", "probe"}
	case "run":
	default:
		return out, errors.New("unknown command")
	}
	out.Cases, err = s.run(p, kinds)
	if err != nil {
		return out, err
	}
	if !passing(out.Cases) {
		return out, errors.New("case failed")
	}
	if command == "minimize" || command == "check" {
		return s.experiments(command, f, p, out)
	}
	return out, nil
}

func (s *Session) experiments(command string, f Profile, p confine.Policy, out Report) (Report, error) {
	out.Evidence = map[string][]string{}
	for {
		changed := false
		for i, g := range f.Grants {
			if g.Field == "ExecPaths" {
				var raw string
				_ = json.Unmarshal(g.Value, &raw)
				path, _ := expand(raw, s.s.Vars, f.Vars)
				if path == s.s.Worker {
					out.Evidence[g.ID] = []string{"stage contract requires explicit worker executable"}
					continue
				}
			}
			alternatives := []json.RawMessage{nil}
			if command == "minimize" {
				alternatives = append(alternatives, s.s.Narrow[g.ID]...)
			}
			for _, alt := range alternatives {
				trial := f
				trial.Grants = slices.Clone(f.Grants)
				if alt == nil {
					trial.Grants = slices.Delete(trial.Grants, i, i+1)
				} else {
					trial.Grants[i].Value = alt
				}
				q, err := s.policy(trial)
				if alt != nil && errors.Is(err, errDuplicateRenderedGrant) {
					continue
				}
				if err != nil {
					return out, err
				}
				r, err := Compare(p, q)
				if err != nil {
					return out, err
				}
				if alt == nil && r == Wider && strings.HasPrefix(g.Field, "Max") {
					out.Evidence[g.ID] = []string{"retained resource restriction: removing it raises the effective limit"}
					continue
				}
				if alt != nil && r != Tighter {
					continue
				}
				if err = s.allowed(q); err != nil {
					if command == "check" {
						return out, fmt.Errorf("grant %q evidence requires separately approved experiment: %w", g.ID, err)
					}
					if alt == nil {
						out.Evidence[g.ID] = []string{"removal exceeds approval"}
					}
					continue
				}
				// Even a reviewer-approved experiment may only propose tightening.
				rs, err := s.run(q, []string{"required", "probe"})
				if err != nil {
					return out, err
				}
				var failed []string
				for _, v := range rs {
					if v.Result == "mismatch" || v.Result == "unready" {
						failed = append(failed, v.Case)
					}
				}
				if command == "check" {
					for _, id := range g.NeededBy {
						if !slices.Contains(failed, id) {
							return out, fmt.Errorf("grant %q lacks removal evidence for %q", g.ID, id)
						}
					}
					out.Evidence[g.ID] = failed
					continue
				}
				if len(failed) == 0 && (r == Tighter || r == Equal) {
					out.Changes = append(out.Changes, Change{Grant: g.ID, From: g.Value, To: alt})
					f = trial
					p = q
					changed = true
					delete(out.Evidence, g.ID)
					break
				}
				if alt == nil {
					out.Evidence[g.ID] = failed
				}
			}
			if changed {
				break
			}
		}
		if !changed {
			break
		}
	}
	if command == "minimize" {
		out.Profile = &f
		out.Digest = s.fingerprint(p, f)
		out.Note = "One locally minimal result among the approved removals and supplied narrowings, for the cases run."
	}
	return out, nil
}
