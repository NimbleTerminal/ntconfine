// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build darwin || linux

package ntconfine

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	hostEnvVictimMarker = "nt-helper-hostenv-victim"
	hostEnvReaderMarker = "nt-helper-hostenv-reader"
	hostEnvSecretName   = "NT_TEST_FAKE_SECRET"
)

func init() {
	if len(os.Args) >= 4 && os.Args[1] == hostEnvVictimMarker {
		// A process like a host: a secret in the environment it was
		// started with and a marker among its arguments, which it hides
		// when asked to. It reports what it still sees in os.Args, then
		// waits until its standard input closes.
		hidden := os.Args[3] == "hide" && HideCommandLine()
		fmt.Printf("ready %v %s\n", hidden, os.Args[2])
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	if len(os.Args) >= 4 && os.Args[1] == hostEnvReaderMarker {
		targets := map[string]int{"host": os.Getppid()}
		for _, arg := range os.Args[4:] {
			name, pid, _ := strings.Cut(arg, "=")
			targets[name], _ = strconv.Atoi(pid)
		}
		hostEnvReader(targets, os.Args[2], os.Args[3])
		os.Exit(0)
	}
}

// hostEnvMarkers are what a victim carries: argv on its command line and
// secret in its environment, as hostEnvSecretName.
type hostEnvMarkers struct{ argv, secret string }

func newHostEnvMarkers() hostEnvMarkers {
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)
	return hostEnvMarkers{argv: "argv-marker-" + stamp, secret: "env-marker-" + stamp}
}

// startHostEnvVictim starts this test binary carrying m, calling
// HideCommandLine first if hide is set, and returns its process ID once it
// is running.
func startHostEnvVictim(t *testing.T, m hostEnvMarkers, hide bool) int {
	t.Helper()
	mode := "keep"
	if hide {
		mode = "hide"
	}
	cmd := exec.Command(mustExecutable(t), hostEnvVictimMarker, m.argv, mode)
	cmd.Env = []string{hostEnvSecretName + "=" + m.secret}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if want := fmt.Sprintf("ready %v %s\n", hide, m.argv); err != nil || line != want {
		t.Fatalf("victim (%s) said %q, %v; want %q", mode, line, err, want)
	}
	return cmd.Process.Pid
}

// readHostEnv starts a worker under pol that reads what it can of the
// command line and environment of each target, and of its own host, and
// returns its report: for each name, name_argv says whether m.argv showed.
func readHostEnv(t *testing.T, pol Policy, m hostEnvMarkers, targets map[string]int) map[string]string {
	t.Helper()
	exe := mustExecutable(t)
	args := []string{hostEnvReaderMarker, m.argv, m.secret}
	for name, pid := range targets {
		args = append(args, name+"="+strconv.Itoa(pid))
	}
	h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe, WorkerArgs: args})
	if err != nil {
		t.Fatalf("StartHelper: %v", err)
	}
	defer func() { _ = h.Close() }()
	_ = h.Conn.(*os.File).SetReadDeadline(time.Now().Add(20 * time.Second))
	got := map[string]string{}
	sc := bufio.NewScanner(h.Conn)
	for sc.Scan() {
		if sc.Text() == "done" {
			return got
		}
		name, value, _ := strings.Cut(sc.Text(), "=")
		got[name] = value
	}
	t.Fatalf("worker ended early (%v); got %v; stderr %q", sc.Err(), got, h.Stderr())
	return nil
}

// A process that calls HideCommandLine keeps its arguments, and a confined
// worker no longer finds them on its command line, while it still finds
// those of a process that did not call it. On Linux the policy makes /proc
// readable, as nothing else would let the worker read a command line.
func TestWorkerCannotReadAHiddenCommandLine(t *testing.T) {
	requireSandbox(t)
	m := newHostEnvMarkers()
	targets := map[string]int{
		"kept":   startHostEnvVictim(t, m, false),
		"hidden": startHostEnvVictim(t, m, true),
	}
	pol := DefaultPolicy(mustExecutable(t))
	if runtime.GOOS == "linux" {
		pol.ReadPaths = append(pol.ReadPaths, "/proc")
	}
	got := readHostEnv(t, pol, m, targets)
	for name, want := range map[string]string{"kept_argv": "true", "hidden_argv": "false"} {
		if got[name] != want {
			t.Errorf("%s = %q, want %q (all: %v)", name, got[name], want, got)
		}
	}
}

func requireSandbox(t *testing.T) {
	t.Helper()
	if !Available() {
		if os.Getenv("NT_REQUIRE_SANDBOX") == "1" {
			t.Fatal("OS enforcement unavailable here (NT_REQUIRE_SANDBOX=1)")
		}
		t.Skip("OS enforcement unavailable here")
	}
}

func mustExecutable(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}
