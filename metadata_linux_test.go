// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// The stage of a worker with AllowMetadata is two processes: one that stays
// outside the namespace to pass on the exit status, and the worker. Closing
// the helper must end both, and the worker's own exit status and stderr
// must reach the host as they do without the option.
func TestAllowMetadataWorkerLifecycle(t *testing.T) {
	exe, _ := os.Executable()
	if !Available() || MetadataAvailable(HelperConfig{StagePath: exe}) != nil {
		t.Skip("AllowMetadata unavailable here")
	}
	pol := DefaultPolicy(exe)
	pol.AllowMetadata = true
	token := fmt.Sprintf("lifecycle-%d", os.Getpid())
	running := func() (n int) {
		entries, _ := os.ReadDir("/proc")
		for _, e := range entries {
			if b, err := os.ReadFile("/proc/" + e.Name() + "/cmdline"); err == nil && strings.Contains(string(b), token) && !strings.Contains(string(b), "-test.run") {
				n++
			}
		}
		return n
	}
	h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe, WorkerArgs: []string{stderrMarker, token, strings.Repeat("x", 96<<10)}})
	if err != nil {
		t.Fatalf("StartHelper: %v", err)
	}
	line, err := bufio.NewReader(h.Conn).ReadString('\n')
	if err != nil || line != "ready\n" {
		t.Fatalf("worker did not come up: %q, %v; stderr %q", line, err, h.Stderr())
	}
	if n := running(); n != 1 {
		t.Errorf("%d processes carry the worker's arguments while it runs, want 1", n)
	}
	if got := h.Stderr(); !strings.Contains(got, "worker-stderr") {
		t.Errorf("the worker's stderr did not reach the host: %q", got)
	}
	_ = h.Close()
	deadline := time.Now().Add(3 * time.Second)
	for running() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := running(); n != 0 {
		t.Errorf("%d worker processes are left after Close", n)
	}
}

// A worker that is a system program, owned by root, as a shell or a tool
// runner is. Inside the user namespace root's files appear to belong to
// "nobody", which must not stop the stage starting it, and the worker must
// still be confined.
func TestAllowMetadataWithASystemWorker(t *testing.T) {
	exe, _ := os.Executable()
	if !Available() || MetadataAvailable(HelperConfig{StagePath: exe}) != nil {
		t.Skip("AllowMetadata unavailable here")
	}
	// The stage starts the worker under its resolved path, which a
	// multi-call binary such as busybox does not answer to as a shell.
	if sh, err := filepath.EvalSymlinks("/bin/sh"); err != nil || filepath.Base(sh) == "busybox" {
		t.Skipf("/bin/sh here is %s", sh)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "theirs.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	pol := Policy{
		ReadPaths:     []string{"/bin", "/usr/bin", "/lib", "/usr/lib", "/etc/ld.so.cache", outside},
		ExecPaths:     append([]string{"/bin", "/usr/bin"}, DefaultExecPaths()...),
		WritePaths:    []string{dir},
		AllowTruncate: true,
		AllowMetadata: true,
	}
	script := "cd " + dir + " && echo x > f && chmod 700 f && echo in=ok; chmod 644 " + outside + " 2>/dev/null && echo out=changed; echo done"
	cmd, _, err := Command(HelperConfig{Policy: pol, WorkerPath: "/bin/sh", WorkerArgs: []string{"-c", script}, StagePath: exe})
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	out, err := cmd.Output()
	if err != nil || !strings.Contains(string(out), "in=ok") || !strings.Contains(string(out), "done") {
		t.Fatalf("a root-owned worker did not run its script: %q, %v, stderr %q", out, err, cmd.Stderr)
	}
	if strings.Contains(string(out), "out=changed") {
		t.Error("the worker changed the mode of a file outside its writable path")
	}
	if st, _ := os.Stat(filepath.Join(dir, "f")); st == nil || st.Mode().Perm() != 0o700 {
		t.Errorf("the worker's own file: %v", st)
	}
	if st, _ := os.Stat(outside); st == nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the file outside: %v", st)
	}
	// The stage passes on the worker's exit status.
	cmd, _, err = Command(HelperConfig{Policy: pol, WorkerPath: "/bin/sh", WorkerArgs: []string{"-c", "exit 7"}, StagePath: exe})
	if err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Errorf("worker exit status 7 arrived as %v", err)
	}
}

// platformMetadataEscapes tries, on Linux, to undo the read-only mounts and
// the other routes to a file's metadata. Each must fail: nil means it worked.
func platformMetadataEscapes(dir, outside string) map[string]error {
	out := map[string]error{
		"out_setxattr":   syscall.Setxattr(outside, "user.ntconfine", []byte("1"), 0),
		"out_remount_rw": syscall.Mount("", "/", "", syscall.MS_REMOUNT|syscall.MS_BIND, ""),
		"out_setattr_rw": mountSetattr("/", 0, mountAttrRdonly, true),
		"out_umount":     syscall.Unmount(dir, syscall.MNT_DETACH),
		"out_unshare":    syscall.Unshare(syscall.CLONE_NEWNS),
	}
	// The same change through the calls Linux added in 6.13 and 6.17. A
	// kernel without them answers ENOSYS, which is a refusal too.
	out["out_setxattrat"] = setxattrat(outside, "user.ntconfine", []byte("1"))
	out["out_removexattrat"] = removexattrat(outside, "user.ntconfine")
	out["out_file_setattr"] = fileSetattrNoDump(outside)
	// A new file elsewhere on a writable-by-permission directory.
	out["out_create_sibling"] = os.WriteFile(filepath.Join(filepath.Dir(outside), "new.txt"), []byte("x"), 0o600)
	// "false: none" is the wanted answer: no capability is left.
	out["capabilities"] = errors.New("none")
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			for _, k := range []string{"CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"} {
				if v, ok := strings.CutPrefix(line, k); ok && strings.Trim(strings.TrimSpace(v), "0") != "" {
					out["capabilities"] = nil
				}
			}
		}
	}
	return out
}

const atFDCWDTest = ^uintptr(99) // -100

// setxattrat(2), Linux 6.13: setxattr by directory descriptor and path.
func setxattrat(path, name string, value []byte) error {
	p, _ := syscall.BytePtrFromString(path)
	n, _ := syscall.BytePtrFromString(name)
	args := struct {
		value uint64
		size  uint32
		flags uint32
	}{uint64(uintptr(unsafe.Pointer(&value[0]))), uint32(len(value)), 0}
	if _, _, errno := syscall.Syscall6(463, atFDCWDTest, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&args)), unsafe.Sizeof(args)); errno != 0 {
		return errno
	}
	return nil
}

// removexattrat(2), Linux 6.13.
func removexattrat(path, name string) error {
	p, _ := syscall.BytePtrFromString(path)
	n, _ := syscall.BytePtrFromString(name)
	if _, _, errno := syscall.Syscall6(466, atFDCWDTest, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(n)), 0, 0); errno != 0 {
		return errno
	}
	return nil
}

// fileSetattrNoDump sets the no-dump flag with file_setattr(2), Linux 6.17,
// which an owner may do to its own file.
func fileSetattrNoDump(path string) error {
	p, _ := syscall.BytePtrFromString(path)
	const fsXflagNodump = 0x80
	attr := struct {
		xflags                                uint64
		extsize, nextents, projid, cowextsize uint32
	}{xflags: fsXflagNodump}
	if _, _, errno := syscall.Syscall6(469, atFDCWDTest, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0, 0); errno != 0 {
		return errno
	}
	return nil
}

const metadataFDMarker = "nt-helper-metadata-fd"

func init() {
	if len(os.Args) >= 3 && os.Args[1] == metadataFDMarker {
		metadataFDWorker(os.Args[2])
		os.Exit(0)
	}
}

// metadataFDWorker runs inside the confined worker. Descriptor 4 is one the
// host opened and passed in; the worker tries to change metadata through it.
func metadataFDWorker(kind string) {
	conn := WorkerConn()
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintln(conn, "started=true")
	report := func(name string, err error) {
		if err == nil {
			_, _ = fmt.Fprintf(conn, "%s=true\n", name)
		} else {
			_, _ = fmt.Fprintf(conn, "%s=false: %v\n", name, err)
		}
	}
	switch kind {
	case "file", "fifo":
		report("fchmod", syscall.Fchmod(4, 0o644))
	case "dir":
		// A directory descriptor reaches whatever is under it, and above.
		report("fchmodat", syscall.Fchmodat(4, "theirs.txt", 0o644, 0))
		report("fchmodat_dotdot", syscall.Fchmodat(4, "../"+os.Args[3]+"/theirs.txt", 0o644, 0))
	}
	_, _ = fmt.Fprintln(conn, "done")
}

// The read-only mounts that confine a worker's metadata changes are those of
// its own mount namespace. A file or directory the host opened and handed
// over is on the host's mount, which is not read-only, so the worker could
// change its mode (and, from a directory, that of anything the user owns).
// Such a descriptor must stop the worker starting. A pipe is no such thing,
// but a named pipe is a file like any other.
func TestAllowMetadataRefusesFilesAndDirectoriesOpenedByTheHost(t *testing.T) {
	exe, _ := os.Executable()
	if !Available() || MetadataAvailable(HelperConfig{StagePath: exe}) != nil {
		t.Skip("AllowMetadata unavailable here")
	}
	for _, c := range []struct {
		name, kind string
		refused    bool
	}{
		{"a file outside the writable path", "file", true},
		{"a directory outside the writable path", "dir", true},
		{"a named pipe outside the writable path", "fifo", true},
		{"a pipe", "pipe", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			writeDir, readDir := t.TempDir(), t.TempDir()
			outside := filepath.Join(readDir, "theirs.txt")
			if err := os.WriteFile(outside, []byte("must survive"), 0o600); err != nil {
				t.Fatal(err)
			}
			var passed *os.File
			var err error
			switch c.kind {
			case "file":
				passed, err = os.Open(outside)
			case "fifo":
				// Opened for reading and writing, which does not wait for
				// the other end.
				outside = filepath.Join(readDir, "theirs.fifo")
				if err := syscall.Mkfifo(outside, 0o600); err != nil {
					t.Fatal(err)
				}
				passed, err = os.OpenFile(outside, os.O_RDWR, 0)
			case "dir":
				passed, err = os.Open(readDir)
			case "pipe":
				var w *os.File
				passed, w, err = os.Pipe()
				if err == nil {
					defer func() { _ = w.Close() }()
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = passed.Close() }()
			pol := DefaultPolicy(exe, readDir)
			pol.WritePaths = []string{writeDir}
			pol.AllowMetadata = true
			h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe, ExtraFiles: []*os.File{passed},
				WorkerArgs: []string{metadataFDMarker, c.kind, filepath.Base(readDir)}})
			if err != nil {
				t.Fatalf("StartHelper: %v", err)
			}
			got := map[string]string{}
			sc := bufio.NewScanner(h.Conn)
			for sc.Scan() {
				name, value, _ := strings.Cut(sc.Text(), "=")
				got[name] = value
			}
			_ = h.Close()
			if st, err := os.Stat(outside); err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("the file outside the writable path now has mode %v (%v); worker said %v", st.Mode().Perm(), err, got)
			}
			if started := got["started"] == "true"; started == c.refused {
				t.Errorf("worker started=%v, want refused=%v; worker said %v; stderr %q", started, c.refused, got, h.Stderr())
			}
			if c.refused && !strings.Contains(h.Stderr(), "descriptor 4") {
				t.Errorf("the refusal does not name the descriptor: %q", h.Stderr())
			}
		})
	}
}

// Inside the user namespace the stage cannot tell who owns the worker binary:
// every owner but its own user looks like the overflow user. It may accept
// such an owner only for the very file the outer stage opened and checked.
// Any other file with that apparent owner (one another user swapped in at
// the same path, say) must be refused as an untrusted owner always was.
func TestOverflowOwnerIsAcceptedOnlyForTheFileTheOuterStageChecked(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, to make files owned by the overflow user")
	}
	raw, err := os.ReadFile("/proc/sys/kernel/overflowuid")
	if err != nil {
		t.Fatal(err)
	}
	var overflow int
	if _, err := fmt.Sscan(string(raw), &overflow); err != nil || overflow == 0 {
		t.Fatalf("overflow uid %q: %v", raw, err)
	}
	dir := t.TempDir()
	binary := func(name string) (string, os.FileInfo) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, overflow, overflow); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return path, st
	}
	checked, checkedSt := binary("checked")
	other, otherSt := binary("swapped-in")

	if err := verifyBinaryPlatform(checked, checkedSt); err == nil {
		t.Fatal("outside the inner stage, a binary owned by the overflow user must be refused")
	}
	f, err := os.Open(checked)
	if err != nil {
		t.Fatal(err)
	}
	pinnedWorker = f
	defer func() { pinnedWorker = nil; _ = f.Close() }()
	if err := verifyBinaryPlatform(checked, checkedSt); err != nil {
		t.Errorf("the file the outer stage checked is refused: %v", err)
	}
	if err := verifyBinaryPlatform(other, otherSt); err == nil {
		t.Error("another file that merely appears to have the same owner is accepted")
	}
}

func TestWriteAllFDTransfersLargeSpec(t *testing.T) {
	var p [2]int
	if err := syscall.Pipe2(p[:], syscall.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	r := os.NewFile(uintptr(p[0]), "pipe-r")
	defer func() { _ = r.Close() }()

	payload := strings.Repeat("abcd", 64<<10) // 256 KiB > default 64 KiB pipe buffer
	errCh := make(chan error, 1)
	go func() {
		err := writeAllFD(p[1], payload)
		_ = syscall.Close(p[1])
		errCh <- err
	}()

	var buf strings.Builder
	buf.Grow(len(payload))
	tmp := make([]byte, 8192)
	for {
		n, err := r.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if err != nil {
			break
		}
	}
	if err := <-errCh; err != nil {
		t.Fatalf("writeAllFD: %v", err)
	}
	if buf.String() != payload {
		t.Fatalf("read %d bytes, want %d", buf.Len(), len(payload))
	}
}

const (
	refusingProbeMarker = "nt-helper-refusing-probe"
	hungProbeMarker     = "nt-helper-hung-probe"
)

func init() {
	// Stand-ins for a stage answering MetadataAvailable's probe. The first
	// refuses until the named file exists, as a machine does until its
	// administrator allows user namespaces; the second never answers.
	if len(os.Args) >= 3 && os.Args[1] == refusingProbeMarker {
		if _, err := os.Stat(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "user namespaces are not allowed yet")
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) >= 2 && os.Args[1] == hungProbeMarker {
		time.Sleep(time.Hour)
		os.Exit(1)
	}
}

// What stops AllowMetadata can be put right while the host runs: an
// administrator installs an AppArmor profile, or changes a sysctl. A "no"
// must therefore be asked again, not remembered for the life of the host.
// A "yes" is remembered.
func TestMetadataAvailableAsksAgainAfterARefusal(t *testing.T) {
	if !Available() {
		t.Skip("OS enforcement unavailable here")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(t.TempDir(), "allowed")
	cfg := HelperConfig{StagePath: exe, StageArgs: []string{refusingProbeMarker, allowed}}
	if err := MetadataAvailable(cfg); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "not allowed yet") {
		t.Fatalf("while the machine refuses: %v, want ErrUnavailable with the stage's reason", err)
	}
	if err := os.WriteFile(allowed, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MetadataAvailable(cfg); err != nil {
		t.Fatalf("after the machine was changed to allow it: %v, want nil", err)
	}
	if err := os.Remove(allowed); err != nil {
		t.Fatal(err)
	}
	if err := MetadataAvailable(cfg); err != nil {
		t.Errorf("a stage that has answered yes was asked again: %v", err)
	}
}

// A stage that never answers the probe must not hang the host.
func TestMetadataAvailableGivesUpOnAStageThatDoesNotAnswer(t *testing.T) {
	if !Available() {
		t.Skip("OS enforcement unavailable here")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	defer func(d time.Duration) { metadataProbeTimeout = d }(metadataProbeTimeout)
	metadataProbeTimeout = 200 * time.Millisecond
	done := make(chan error, 1)
	go func() { done <- MetadataAvailable(HelperConfig{StagePath: exe, StageArgs: []string{hungProbeMarker}}) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "did not answer") {
			t.Errorf("a stage that does not answer: %v, want ErrUnavailable saying so", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("MetadataAvailable is still waiting for a stage that does not answer")
	}
}

// The outer stage marks the inner one through its environment. Only a
// policy with AllowMetadata has an inner stage, and that stage checks for
// itself that it is in a namespace made for it. For any other policy the
// mark must change nothing: whoever starts the stage controls its
// environment, and a mark there once switched off the stage's check of its
// own binary and let stray descriptors through to the worker.
func TestStageNamespaceMarkAloneChangesNothing(t *testing.T) {
	if !Available() {
		if os.Getenv("NT_REQUIRE_SANDBOX") == "1" {
			t.Fatal("OS enforcement unavailable here (NT_REQUIRE_SANDBOX=1)")
		}
		t.Skip("OS enforcement unavailable here")
	}
	exe := resolvedExecutable(t)

	t.Run("the stage still refuses a policy that could rewrite it", func(t *testing.T) {
		pol := DefaultPolicy(exe)
		pol.WritePaths = []string{filepath.Dir(exe)}
		token, err := EncodeStageSpec(StageSpec{Version: SpecVersion, Policy: pol, WorkerPath: exe, WorkerArgs: []string{sameUserExitMarker}})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, StageArg, token)
		cmd.Env = []string{stageNamespaceEnv}
		out, err := cmd.CombinedOutput()
		if want := "would let the worker change " + exe; err == nil || !strings.Contains(string(out), want) {
			t.Errorf("stage: %v, output %q; want it to refuse with %q", err, out, want)
		}
	})

	t.Run("the worker still gets only the contract's descriptors", func(t *testing.T) {
		pipe := func() (*os.File, *os.File) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
			return r, w
		}
		intended, _ := pipe()
		stray, _ := pipe()
		specR, specW := pipe()
		spec, err := EncodeStageSpec(StageSpec{Policy: DefaultPolicy(exe), WorkerPath: exe, WorkerArgs: []string{descriptorsMarker, "3", "5"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := specW.WriteString(spec); err != nil {
			t.Fatal(err)
		}
		_ = specW.Close()
		cmd := exec.Command(exe, StageArg, "fd:4")
		cmd.ExtraFiles = []*os.File{intended, specR, stray} // 3, 4, 5
		cmd.Env = []string{stageNamespaceEnv}
		out, err := cmd.CombinedOutput()
		if want := "fd3=open\nfd5=closed\n"; err != nil || string(out) != want {
			t.Errorf("stage: %v, worker saw %q, want %q", err, out, want)
		}
	})
}

// Which write paths get a bind mount of their own in the worker's mount
// namespace: all but one that another already covers.
func TestBindsNeededLeavesOutAPathAnotherCovers(t *testing.T) {
	// Mount 1 holds /w and most of what is under it; /w/vol is a filesystem
	// mounted there (mount 2); /else is on mount 1 too.
	mounts := map[string]int{"/w": 1, "/w/sub": 1, "/w/sub/deep": 1, "/w/vol": 2, "/w/vol/x": 2, "/else": 1, "/": 1, "/wide": 1}
	id := func(p string) (int, bool) { n, ok := mounts[p]; return n, ok }
	for _, c := range []struct {
		name        string
		paths, want []string
	}{
		{"one path", []string{"/w"}, []string{"/w"}},
		{"a path inside another", []string{"/w", "/w/sub"}, []string{"/w"}},
		{"given inner first", []string{"/w/sub", "/w"}, []string{"/w"}},
		{"three deep", []string{"/w/sub/deep", "/w", "/w/sub"}, []string{"/w"}},
		{"siblings", []string{"/w/sub", "/else"}, []string{"/w/sub", "/else"}},
		{"a filesystem mounted inside keeps its own", []string{"/w", "/w/vol"}, []string{"/w", "/w/vol"}},
		{"and covers what is inside it", []string{"/w", "/w/vol", "/w/vol/x"}, []string{"/w", "/w/vol"}},
		{"a path given twice", []string{"/w", "/w"}, []string{"/w"}},
		{"a name that only begins like another", []string{"/w", "/wide"}, []string{"/w", "/wide"}},
		{"the root covers its own mount", []string{"/", "/w", "/w/vol"}, []string{"/", "/w/vol"}},
		{"a path whose mount is not known", []string{"/w", "/w/unknown"}, []string{"/w", "/w/unknown"}},
	} {
		if got := bindsNeeded(c.paths, id); !slices.Equal(got, c.want) {
			t.Errorf("%s: bindsNeeded(%q) = %q, want %q", c.name, c.paths, got, c.want)
		}
	}
}

// A policy that is going to be refused for what it would let the worker do
// to the stage is refused before the stage is run at all. The check that
// AllowMetadata works here runs the stage, and once came first.
func TestTheStageIsNotRunBeforeItsWritePathsAreChecked(t *testing.T) {
	exe, _ := os.Executable()
	if !Available() {
		t.Skip("no sandbox here")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh here")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// A stage that leaves a mark when it is run, in a directory the policy
	// makes writable. The mark is named from the script's own path ($0), so
	// that no path is written into the script, where a space would split it.
	stage := filepath.Join(dir, "ntconfine-stage")
	ran := stage + ".ran"
	if err := os.WriteFile(stage, []byte("#!/bin/sh\n: > \"$0.ran\"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	pol := DefaultPolicy(exe)
	pol.WritePaths = []string{dir}
	pol.AllowMetadata = true
	_, _, err = Command(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: stage, WorkerArgs: []string{sleepMarker}})
	if err == nil || !strings.Contains(err.Error(), "would let the worker change "+stage) {
		t.Errorf("Command: %v, want the policy refused for what it lets the worker do to the stage", err)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("the stage was run before the policy was refused")
	}
}

// A host that names no stage uses the one beside its own executable. That
// name can itself be a symbolic link, leading through others: a link beside
// the host to a link in some other directory to the stage. Resolving the
// sibling before the check lost those links, and a policy whose write path
// held one of them was accepted.
func TestTheStageBesideTheHostIsCheckedByItsLinksToo(t *testing.T) {
	exe, _ := os.Executable()
	if !Available() {
		t.Skip("no sandbox here")
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	sibling := filepath.Join(filepath.Dir(resolved), DefaultStageBinary)
	if _, err := os.Lstat(sibling); err == nil {
		t.Skipf("%s exists already", sibling)
	}
	links, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	middle := filepath.Join(links, "stage")
	if err := os.Symlink(resolved, middle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(middle, sibling); err != nil {
		t.Skipf("cannot put a stage beside this program: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(sibling) })
	pol := DefaultPolicy(exe)
	pol.WritePaths = []string{links}
	want := "would let the worker replace the symbolic link " + middle
	h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, WorkerArgs: []string{sleepMarker}})
	if err == nil || !strings.Contains(err.Error(), want) {
		if err == nil {
			_ = h.Close()
		}
		t.Errorf("StartHelper with the stage beside the host: %v, want %q", err, want)
	}
	if err := MetadataAvailable(HelperConfig{Policy: pol}); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("MetadataAvailable with the stage beside the host: %v, want %q", err, want)
	}
}

// MetadataAvailable runs the stage to find out. A host may call it itself,
// before StartHelper, with the configuration it means to use. If that policy
// would let a worker change the stage, the answer is the refusal StartHelper
// will give, and the stage is not run: not the first time, and not from what
// an earlier call remembers.
func TestMetadataAvailableRefusesBeforeItRunsTheStage(t *testing.T) {
	exe, _ := os.Executable()
	if !Available() {
		t.Skip("no sandbox here")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh here")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// The mark is named from the script's own path, as above.
	stage := filepath.Join(dir, "ntconfine-stage")
	ran := stage + ".ran"
	if err := os.WriteFile(stage, []byte("#!/bin/sh\n: > \"$0.ran\"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	pol := DefaultPolicy(exe)
	pol.WritePaths = []string{dir}
	err = MetadataAvailable(HelperConfig{Policy: pol, StagePath: stage})
	if err == nil || !strings.Contains(err.Error(), "would let the worker change "+stage) {
		t.Errorf("MetadataAvailable: %v, want the policy refused for what it lets the worker do to the stage", err)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("the stage was run before the policy was refused")
	}

	// A stage that has answered yes is remembered. The policy is still asked.
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	_ = MetadataAvailable(HelperConfig{StagePath: real})
	pol.WritePaths = []string{filepath.Dir(real)}
	err = MetadataAvailable(HelperConfig{Policy: pol, StagePath: real})
	if err == nil || !strings.Contains(err.Error(), "would let the worker change "+real) {
		t.Errorf("MetadataAvailable for a stage already asked about: %v, want the policy refused", err)
	}
}

// An updater repoints a link (a "current" directory) while the host starts
// workers. The stage that runs must be one whose own place the policy was
// checked against: checking what the name leads to at one moment and running
// what it leads to at the next lets the link change in between, and a stage
// inside a write path then starts, outside any confinement. So whichever stage
// the name leads to, a start either is refused or runs the one that was
// checked, and the probe for AllowMetadata runs no other.
func TestAStageSwitchedWhileItIsChosenIsNeverRunFromAWritePath(t *testing.T) {
	exe, _ := os.Executable()
	if !Available() {
		t.Skip("no sandbox here")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh here")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside, inside, links := filepath.Join(base, "outside"), filepath.Join(base, "inside"), filepath.Join(base, "links")
	for _, d := range []string{outside, inside, links} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	good := filepath.Join(outside, "ntconfine-stage")
	bad := filepath.Join(inside, "ntconfine-stage")
	if err := os.WriteFile(good, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The stage that must not run leaves a mark, named from its own path
	// ($0): no path is written into the script, where a space would split it.
	if err := os.WriteFile(bad, []byte("#!/bin/sh\n: > \"$0.ran\"\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(links, "ntconfine-stage")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	// The mark is beside whichever name the stage was run by: its own, or the
	// link's, were a launch to go through the link.
	ran := func() bool {
		for _, name := range []string{bad, link} {
			if _, err := os.Stat(name + ".ran"); err == nil {
				return true
			}
		}
		return false
	}
	pol := DefaultPolicy(exe)
	pol.WritePaths = []string{inside}
	cfg := HelperConfig{Policy: pol, WorkerPath: exe, StagePath: link}

	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		next := link + ".next"
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			target := good
			if i%2 == 1 {
				target = bad
			}
			_ = os.Remove(next)
			if os.Symlink(target, next) == nil {
				_ = os.Rename(next, link)
			}
		}
	}()
	defer func() { close(stop); <-stopped }()

	t.Run("Command", func(t *testing.T) {
		var started, refused int
		for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
			cmd, _, err := Command(cfg)
			if err != nil {
				refused++
				continue
			}
			started++
			for _, f := range cmd.ExtraFiles {
				_ = f.Close()
			}
			if cmd.Path != good {
				t.Fatalf("Command would run %s, a stage inside the write path %s", cmd.Path, inside)
			}
		}
		if started == 0 || refused == 0 {
			t.Errorf("the link led to one stage throughout (%d starts, %d refusals): nothing was tried", started, refused)
		}
	})
	t.Run("MetadataAvailable", func(t *testing.T) {
		var yes, no int
		for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
			if err := MetadataAvailable(cfg); err != nil {
				no++
			} else {
				yes++
			}
			if ran() {
				t.Fatalf("MetadataAvailable ran the stage inside the write path %s", inside)
			}
		}
		if yes == 0 || no == 0 {
			t.Errorf("the link led to one stage throughout (%d yes, %d no): nothing was tried", yes, no)
		}
	})
}
