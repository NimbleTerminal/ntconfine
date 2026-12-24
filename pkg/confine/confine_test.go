// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: MIT

package confine

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestEncodeDecodeStageSpec(t *testing.T) {
	spec := StageSpec{
		Policy: Policy{
			ReadPaths:    []string{"/usr/lib", "/tmp/work"},
			ExecPaths:    []string{"/usr/bin/true"},
			MaxProcesses: 4096,
		},
		WorkerPath: "/usr/bin/true",
		WorkerArgs: []string{"--worker", "/tmp/work"},
	}
	if err := spec.Policy.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	enc, err := EncodeStageSpec(spec)
	if err != nil {
		t.Fatalf("EncodeStageSpec: %v", err)
	}
	got, err := DecodeStageSpec(enc)
	if err != nil {
		t.Fatalf("DecodeStageSpec: %v", err)
	}
	if got.Version != SpecVersion || got.WorkerPath != spec.WorkerPath || len(got.WorkerArgs) != 2 {
		t.Fatalf("DecodeStageSpec = %+v, want %+v", got, spec)
	}

	// Unsupported version must fail.
	badVer, err := EncodeStageSpec(StageSpec{
		Version:    99,
		Policy:     spec.Policy,
		WorkerPath: spec.WorkerPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeStageSpec(badVer); err == nil {
		t.Fatal("DecodeStageSpec accepted unsupported version 99")
	}
}

// A stage refuses a spec with a field it does not know: the host may be
// asking for a restriction this stage cannot apply. Every field the other
// encoders write (the Rust client, and the example in USAGE.md) is known.
func TestDecodeStageSpecRefusesUnknownFields(t *testing.T) {
	enc := func(body string) string { return base64.RawURLEncoding.EncodeToString([]byte(body)) }
	for name, body := range map[string]string{
		"rust client, every field": `{"version":1,"worker_path":"/bin/true","worker_args":["-x"],"policy":{"read_paths":["/usr/lib"],"write_paths":[],"exec_paths":["/bin/true"],"allow_unsandboxed":false,"max_address_space":0,"max_open_files":0,"max_processes":0,"proxy_socket":"/run/p.sock","allow_truncate":true,"allow_signals":true,"allow_metadata":true,"gpu":true}}`,
		"usage example":            `{"version":1,"policy":{"read_paths":["/usr/lib"],"write_paths":[],"exec_paths":["/bin/true"],"allow_unsandboxed":false,"max_address_space":4294967296,"max_open_files":256,"max_processes":64,"proxy_socket":"","allow_truncate":false,"allow_signals":false,"allow_metadata":false,"gpu":false,"camera":false},"worker_path":"/bin/true","worker_args":["--worker"]}`,
		"trailing whitespace":      `{"worker_path":"/bin/true","policy":{"exec_paths":["/bin/true"]}}` + " \n",
	} {
		if _, err := DecodeStageSpec(enc(body)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, body := range map[string]string{
		"unknown policy field": `{"worker_path":"/bin/true","policy":{"exec_paths":["/bin/true"],"deny_everything":true}}`,
		"unknown top field":    `{"worker_path":"/bin/true","policy":{"exec_paths":["/bin/true"]},"sandbox_level":2}`,
	} {
		_, err := DecodeStageSpec(enc(body))
		if err == nil || !strings.Contains(err.Error(), "does not know") {
			t.Errorf("%s: err = %v, want a refusal naming the unknown field", name, err)
		}
	}
	if _, err := DecodeStageSpec(enc(`{"worker_path":"/bin/true","policy":{}} {"worker_path":"/x"}`)); err == nil {
		t.Error("accepted a second JSON value after the spec")
	}
}

func TestBoundedBufferStripsControls(t *testing.T) {
	b := NewBoundedBuffer(32)
	_, _ = b.Write([]byte("hello\x1b[31m-world\x00\n"))
	if got := b.String(); got != "hello-world" {
		t.Fatalf("BoundedBuffer.String() = %q, want %q", got, "hello-world")
	}
}

func TestSanitizeTerminalText(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"plain\ttext\nline two", "plain\ttext\nline two"},
		{"a\x1b[1;31mb\x1b[0mc", "abc"},
		{"a\x1b]0;title\x07b", "ab"},
		{"a\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\b", "alinkb"},
		{"a\x1bPpayload\x1b\\b", "ab"},
		{"a\x1b]unterminated\nnext", "a\nnext"},
		{"a\u009b31mb", "ab"},
		{"a\u009d0;t\u009cb", "ab"},
		{"a\x1b(Bb", "ab"},
		{"a\x1bcb", "ab"},
		{"a\x1b", "a"},
		{"a\x1b[", "a"},
		{"safe\u202egnp.exe", "safegnp.exe"},
		{"a\u2066b\u2069c\u200e\u200f\u061c", "abc"},
		{"a\xffb\x7f\x00\rc", "abc"},
		{"caf\u00e9 \u2713", "caf\u00e9 \u2713"},
	} {
		if got := SanitizeTerminalText(tc.in); got != tc.want {
			t.Errorf("SanitizeTerminalText(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func FuzzSanitizeTerminalText(f *testing.F) {
	f.Add("hello\x1b[31m\x1b]0;t\x07\u202e")
	f.Fuzz(func(t *testing.T, in string) {
		for _, r := range SanitizeTerminalText(in) {
			if r == '\n' || r == '\t' {
				continue
			}
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == utf8.RuneError || isBidiControl(r) {
				t.Fatalf("SanitizeTerminalText(%q) kept %U", in, r)
			}
		}
	})
}

func TestPolicyValidateCapsAndCleanPaths(t *testing.T) {
	for _, bad := range []string{"/a/../etc", "/a/./b", "/a//b", "/a/", "/.."} {
		if err := (Policy{ExecPaths: []string{bad}}).Validate(); err == nil {
			t.Errorf("Validate accepted unclean path %q", bad)
		}
	}
	many := make([]string, MaxPolicyPaths+1)
	for i := range many {
		many[i] = "/r"
	}
	if err := (Policy{ExecPaths: []string{"/w"}, ReadPaths: many}).Validate(); err == nil {
		t.Error("Validate accepted an oversized path list")
	}
	if err := (Policy{ExecPaths: []string{"/w"}, ReadPaths: many[:MaxPolicyPaths]}).Validate(); err != nil {
		t.Errorf("Validate rejected a list at the cap: %v", err)
	}
	long := "/" + strings.Repeat("x", MaxPolicyPathBytes)
	if err := (Policy{ExecPaths: []string{"/w"}, ReadPaths: []string{long}}).Validate(); err == nil {
		t.Error("Validate accepted oversized total path bytes")
	}
}

// Sound has no fallback: a worker that may play it is confined, or not started.
func TestSpeakerNeedsConfinement(t *testing.T) {
	const want = "ntconfine: Speaker requires enforced macOS confinement"
	pol := Policy{ExecPaths: []string{"/bin/true"}, Speaker: true}
	err := pol.Validate()
	if runtime.GOOS == "darwin" && err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if runtime.GOOS != "darwin" && (err == nil || err.Error() != want) {
		t.Fatalf("Validate = %v, want %s", err, want)
	}
	pol.AllowUnsandboxed = true
	if err := pol.Validate(); err == nil || err.Error() != want {
		t.Fatalf("Validate with AllowUnsandboxed = %v, want %s", err, want)
	}
}

func TestEncodeStageSpecRejectsOversize(t *testing.T) {
	spec := StageSpec{WorkerPath: "/w", WorkerArgs: []string{strings.Repeat("a", MaxSpecBytes)}}
	if _, err := EncodeStageSpec(spec); err == nil {
		t.Fatal("EncodeStageSpec accepted a spec larger than MaxSpecBytes")
	}
}

func FuzzDecodeStageSpec(f *testing.F) {
	seed, _ := EncodeStageSpec(StageSpec{
		Policy:     Policy{ExecPaths: []string{"/bin/echo"}, ReadPaths: []string{"/tmp"}},
		WorkerPath: "/bin/echo",
	})
	f.Add(seed)
	f.Add("")
	f.Add("bad-base64!")

	f.Fuzz(func(t *testing.T, input string) {
		spec, err := DecodeStageSpec(input)
		if err == nil {
			if spec.Version != SpecVersion {
				t.Fatalf("DecodeStageSpec returned Version=%d", spec.Version)
			}
			if err := spec.Policy.Validate(); err == nil {
				for _, p := range strings.Join(append(append(spec.Policy.ReadPaths, spec.Policy.WritePaths...), spec.Policy.ExecPaths...), "") {
					if p < 0x20 || p == 0x7f || (p >= 0x80 && p <= 0x9f) {
						t.Fatalf("Validate accepted control rune %U", p)
					}
				}
				for _, p := range spec.Policy.ExecPaths {
					if !filepath.IsAbs(p) {
						t.Fatalf("Validate accepted non-abs path %q", p)
					}
				}
			}
		}
	})
}

func TestPolicyValidateProxySocket(t *testing.T) {
	base := Policy{ExecPaths: []string{"/usr/bin/true"}, WritePaths: []string{"/work"}}
	with := func(sock string) Policy {
		p := base
		p.ProxySocket = sock
		return p
	}
	longest := "/" + strings.Repeat("s", MaxProxySocketPathBytes-1)
	for _, ok := range []string{"", "/run/ntb/proxy.sock", "/workshop/proxy.sock", longest} {
		if err := with(ok).Validate(); err != nil {
			t.Errorf("Validate(proxy socket %q) = %v", ok, err)
		}
	}
	for name, bad := range map[string]string{
		"relative":                "run/proxy.sock",
		"not clean":               "/run/../run/proxy.sock",
		"trailing slash":          "/run/proxy.sock/",
		"control character":       "/run/pro\nxy.sock",
		"one byte too long":       longest + "s",
		"inside a writable path":  "/work/proxy.sock",
		"deep in a writable path": "/work/a/b/proxy.sock",
		"is a writable path":      "/work",
	} {
		if err := with(bad).Validate(); err == nil {
			t.Errorf("%s: Validate accepted proxy socket %q", name, bad)
		}
	}
	// A worker that may write everywhere may write where any socket lives.
	everywhere := Policy{ExecPaths: []string{"/usr/bin/true"}, WritePaths: []string{"/"}, ProxySocket: "/run/ntb/proxy.sock"}
	if err := everywhere.Validate(); err == nil {
		t.Error("Validate accepted a proxy socket when the root is writable")
	}
	// The field travels in the stage spec under a stable name.
	raw, err := json.Marshal(with("/run/ntb/proxy.sock"))
	if err != nil || !strings.Contains(string(raw), `"proxy_socket":"/run/ntb/proxy.sock"`) {
		t.Errorf("policy JSON = %s (err %v)", raw, err)
	}
	enc, err := EncodeStageSpec(StageSpec{Policy: with("/run/ntb/proxy.sock"), WorkerPath: "/usr/bin/true"})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := DecodeStageSpec(enc)
	if err != nil || spec.Policy.ProxySocket != "/run/ntb/proxy.sock" {
		t.Errorf("decoded proxy socket = %q, %v", spec.Policy.ProxySocket, err)
	}
	// A policy without the field does not mention it, and means no network.
	raw, _ = json.Marshal(base)
	if strings.Contains(string(raw), "proxy_socket") {
		t.Errorf("a policy without a proxy socket mentions one: %s", raw)
	}
}

func TestStartStageInValidatesWorkingDirectory(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("unix StartStageIn validation test")
	}
	spec := StageSpec{
		Policy:     Policy{ExecPaths: []string{"/usr/bin/true"}, GPU: true},
		WorkerPath: "/usr/bin/true",
	}
	if _, err := StartStage("/usr/bin/true", nil, spec); err == nil || !strings.Contains(err.Error(), "StartStageIn") {
		t.Errorf("GPU policy without working directory: err = %v", err)
	}
	if _, err := StartStageIn("/usr/bin/true", nil, "relative/dir", spec); err == nil {
		t.Error("StartStageIn accepted a relative working directory")
	}
}

func TestCheckOutsideWritePathsFailsClosedOnDevNull(t *testing.T) {
	if err := (Policy{}).CheckOutsideWritePaths("/dev/null"); err != nil {
		t.Fatalf("empty WritePaths: %v", err)
	}
	if err := (Policy{WritePaths: []string{"/dev/null"}}).CheckOutsideWritePaths("/dev/null"); err == nil {
		t.Fatal("CheckOutsideWritePaths accepted /dev/null inside WritePaths")
	}
}
