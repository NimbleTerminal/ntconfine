// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// With Policy.AllowMetadata the process a host starts is not the worker but
// the outer stage, which waits for it. The host must not be able to tell:
// a signal it sends reaches the worker, the worker's death by a signal is
// reported as that, and the worker's streams are the worker's alone. Each
// test here runs with and without the option and expects the same.

const outerStageMarker = "nt-helper-outer-stage"

func init() {
	if len(os.Args) >= 3 && os.Args[1] == outerStageMarker {
		outerStageWorker(os.Args[2:])
		os.Exit(3)
	}
}

// outerStageWorker runs inside the confined worker.
func outerStageWorker(args []string) {
	switch args[0] {
	case "handle": // say so when SIGTERM arrives, and exit cleanly
		got := make(chan os.Signal, 1)
		signal.Notify(got, syscall.SIGTERM)
		fmt.Println("ready")
		select {
		case <-got:
			fmt.Println("got-term")
			os.Exit(0)
		case <-time.After(10 * time.Second):
		}
	case "die": // by the given signal
		n, _ := strconv.Atoi(args[1])
		fmt.Println("ready")
		if sig := syscall.Signal(n); sig == syscall.SIGTERM || sig == syscall.SIGKILL {
			_ = syscall.Tgkill(os.Getpid(), syscall.Gettid(), sig)
		} else {
			// The Go runtime answers the others with a traceback and an
			// exit status; a worker in another language dies of them.
			dieBySignal(sig)
		}
		time.Sleep(10 * time.Second)
	case "close": // close its output and stay
		_ = syscall.Close(1)
		_ = syscall.Close(2)
		time.Sleep(5 * time.Second)
		os.Exit(0)
	case "nested": // use a write path that lies inside another
		outer, inner, doomed := args[1], args[2], args[3]
		try := func(what string, err error) {
			if err != nil {
				fmt.Printf("%s: %v\n", what, err)
			}
		}
		// Without O_TRUNC, which a policy refuses unless it sets AllowTruncate.
		f, err := os.OpenFile(filepath.Join(inner, "f"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		try("create", err)
		_ = f.Close()
		try("rename out of the inner path", os.Rename(filepath.Join(inner, "f"), filepath.Join(outer, "g")))
		try("link into the inner path", os.Link(filepath.Join(outer, "g"), filepath.Join(inner, "h")))
		try("rename the inner path", os.Rename(inner, inner+"-moved"))
		try("remove another inner path", os.Remove(doomed))
		fmt.Println("done")
		os.Exit(0)
	}
}

// withAndWithoutMetadata runs test under a policy without Policy.AllowMetadata
// and under one with it. writePaths, if given, makes each run's write paths.
func withAndWithoutMetadata(t *testing.T, test func(t *testing.T, start func(args ...string) *exec.Cmd), writePaths ...func(t *testing.T) []string) {
	exe, _ := os.Executable()
	if !Available() {
		t.Skip("no sandbox here")
	}
	for _, metadata := range []bool{false, true} {
		name := "without AllowMetadata"
		if metadata {
			name = "with AllowMetadata"
		}
		t.Run(name, func(t *testing.T) {
			if metadata && MetadataAvailable(HelperConfig{StagePath: exe}) != nil {
				t.Skip("AllowMetadata unavailable here")
			}
			pol := DefaultPolicy(exe)
			pol.AllowMetadata = metadata
			for _, make := range writePaths {
				pol.WritePaths = append(pol.WritePaths, make(t)...)
			}
			test(t, func(args ...string) *exec.Cmd {
				cmd, _, err := Command(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe,
					WorkerArgs: append([]string{outerStageMarker}, args...)})
				if err != nil {
					t.Fatalf("Command: %v", err)
				}
				return cmd
			})
		})
	}
}

// startReady starts cmd and waits for the worker to say it is up.
func startReady(t *testing.T, cmd *exec.Cmd) *bufio.Reader {
	t.Helper()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	r := bufio.NewReader(out)
	if line, err := r.ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("the worker did not come up: %q, %v", line, err)
	}
	return r
}

// A host asks its worker to stop with SIGTERM. The worker must get the
// signal and the chance to finish: with AllowMetadata the signal once ended
// the outer stage, and the worker was killed without running its handler.
func TestTheHostsSignalReachesTheWorker(t *testing.T) {
	withAndWithoutMetadata(t, func(t *testing.T, start func(args ...string) *exec.Cmd) {
		cmd := start("handle")
		out := startReady(t, cmd)
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		line, _ := out.ReadString('\n')
		if err := cmd.Wait(); line != "got-term\n" || err != nil {
			t.Errorf("after SIGTERM the worker said %q and ended with %v; want it to handle the signal and exit 0", line, err)
		}
	})
}

// A worker killed by a signal is reported to the host as killed by that
// signal, not as an exit status.
func TestAWorkersDeathBySignalIsReportedAsThat(t *testing.T) {
	withAndWithoutMetadata(t, func(t *testing.T, start func(args ...string) *exec.Cmd) {
		for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL, syscall.SIGSEGV, syscall.SIGUSR1} {
			cmd := start("die", strconv.Itoa(int(sig)))
			startReady(t, cmd)
			err := cmd.Wait()
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Errorf("%v: the worker ended with %v", sig, err)
				continue
			}
			if ws := exit.Sys().(syscall.WaitStatus); !ws.Signaled() || ws.Signal() != sig {
				t.Errorf("%v: reported as %v; want the signal", sig, err)
			}
		}
	})
}

// A worker that closes its output has closed it: the host reads the end of
// the stream then, not when the worker exits. With AllowMetadata the outer
// stage once kept a copy of each of the worker's streams open.
func TestAWorkersOutputClosesWhenTheWorkerClosesIt(t *testing.T) {
	withAndWithoutMetadata(t, func(t *testing.T, start func(args ...string) *exec.Cmd) {
		cmd := start("close")
		cmd.Stderr = nil
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
		began := time.Now()
		ended := make(chan struct{})
		go func() { _, _ = io.Copy(io.Discard, out); close(ended) }()
		select {
		case <-ended:
			t.Logf("the stream ended after %v", time.Since(began).Round(time.Millisecond))
		case <-time.After(3 * time.Second):
			t.Error("the worker closed its output 3 seconds ago and the host has not seen the end of it")
		}
	})
}

// A write path may lie inside another: a project directory, and a build
// directory in it that some other rule also names. The worker treats both as
// ordinary directories of one filesystem. With AllowMetadata each entry was
// once bound as a mount of its own, the inner ones too: the inner directory
// could not be renamed or removed, and nothing could be moved or linked
// across its edge.
func TestAWritePathInsideAnotherIsAnOrdinaryDirectory(t *testing.T) {
	var outer, inner, doomed string
	fresh := func(t *testing.T) []string {
		base, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		outer = filepath.Join(base, "w")
		inner, doomed = filepath.Join(outer, "sub"), filepath.Join(outer, "sub2")
		for _, d := range []string{inner, doomed} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return []string{outer, inner, doomed}
	}
	withAndWithoutMetadata(t, func(t *testing.T, start func(args ...string) *exec.Cmd) {
		out, err := start("nested", outer, inner, doomed).Output()
		if err != nil || string(out) != "done\n" {
			t.Errorf("the worker ended with %v and reported:\n%s", err, out)
		}
		for _, gone := range []string{inner, doomed} {
			if _, err := os.Stat(gone); err == nil {
				t.Errorf("%s is still there", gone)
			}
		}
	}, fresh)
}
