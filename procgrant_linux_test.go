// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

const procGrantMarker = "nt-helper-proc-grant"

func init() {
	if len(os.Args) >= 3 && os.Args[1] == procGrantMarker {
		procGrantWorker(os.Args[2])
		os.Exit(0)
	}
}

// procGrantFiles are the entries of /proc the tests grant: a file of the
// worker's own process, and one of the machine's.
var procGrantFiles = []string{"/proc/self/status", "/proc/cpuinfo"}

// procGrantWorker runs inside the confined worker.
func procGrantWorker(mode string) {
	switch mode {
	case "read": // the granted entries, then again when the host says so
		conn := WorkerConn()
		defer func() { _ = conn.Close() }()
		read := func() string {
			for _, p := range procGrantFiles {
				if _, err := os.ReadFile(p); err != nil {
					return err.Error()
				}
			}
			return "ok"
		}
		_, _ = fmt.Fprintf(conn, "first=%s\n", read())
		_, _ = bufio.NewReader(conn).ReadString('\n')
		_, _ = fmt.Fprintf(conn, "second=%s\n", read())
	case "descriptors": // which are open, and what each names
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			fmt.Println("error:", err)
			return
		}
		for _, e := range entries {
			name, err := os.Readlink("/proc/self/fd/" + e.Name())
			if err != nil {
				continue
			}
			// "path" for a descriptor that only names its file (O_PATH).
			kind := "open"
			if info, _ := os.ReadFile("/proc/self/fdinfo/" + e.Name()); strings.Contains(string(info), "flags:\t01") && len(strings.Fields(strings.SplitN(string(info), "flags:", 2)[1])[0]) >= 8 {
				kind = "path"
			}
			fmt.Printf("%s=%s %s\n", e.Name(), kind, name)
		}
	}
}

// A policy may grant an entry of /proc: a GPU policy grants several, and the
// NVIDIA library fails when it cannot open one. Landlock ties a rule to the
// file it was made for, and the proc filesystem makes each file anew whenever
// the kernel has dropped it from its cache, as it does when memory is short.
// The rule then matched nothing, and a worker lost what its policy granted
// while it ran. Needs root, to make the kernel drop its caches.
func TestAGrantInProcSurvivesTheKernelDroppingItsCaches(t *testing.T) {
	exe, _ := os.Executable()
	if !Available() {
		t.Skip("no sandbox here")
	}
	drop, err := os.OpenFile("/proc/sys/vm/drop_caches", os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("cannot make the kernel drop its caches (%v); run as root with /proc/sys writable", err)
	}
	defer func() { _ = drop.Close() }()
	pol := DefaultPolicy(exe)
	pol.ReadPaths = append(pol.ReadPaths, procGrantFiles...)
	h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe, WorkerArgs: []string{procGrantMarker, "read"}})
	if err != nil {
		t.Fatalf("StartHelper: %v", err)
	}
	defer func() { _ = h.Close() }()
	lines := bufio.NewReader(h.Conn)
	if first, err := lines.ReadString('\n'); err != nil || first != "first=ok\n" {
		t.Fatalf("the worker could not read what it was granted to begin with: %q, %v; stderr %q", first, err, h.Stderr())
	}
	if _, err := drop.WriteString("2\n"); err != nil {
		t.Skipf("cannot make the kernel drop its caches: %v", err)
	}
	if _, err := fmt.Fprintln(h.Conn, "again"); err != nil {
		t.Fatal(err)
	}
	if second, err := lines.ReadString('\n'); err != nil || second != "second=ok\n" {
		t.Errorf("after the kernel dropped its caches the worker read what it was granted: %q, %v; want it still granted", second, err)
	}
}

// The descriptors that keep a policy's /proc entries in the kernel's cache
// reach the worker, since nothing else lives as long as it does. They must
// only name their entries, and keep clear of the descriptors the launch
// contract gives a meaning: a worker started without a connection must not
// find one of them at 3.
func TestDescriptorsKeptForProcEntriesStayClearOfTheContract(t *testing.T) {
	exe, _ := os.Executable()
	if !Available() {
		t.Skip("no sandbox here")
	}
	pol := DefaultPolicy(exe)
	pol.ReadPaths = append(pol.ReadPaths, "/proc/self", "/proc/cpuinfo")
	cmd, _, err := Command(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe, WorkerArgs: []string{procGrantMarker, "descriptors"}})
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("the worker: %v; stderr %q", err, cmd.Stderr)
	}
	kept := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		number, rest, _ := strings.Cut(line, "=")
		kind, name, _ := strings.Cut(rest, " ")
		fd, err := strconv.Atoi(number)
		if err != nil {
			t.Fatalf("the worker reported %q", out)
		}
		if !strings.HasPrefix(name, "/proc/") || strings.HasPrefix(name, "/proc/"+strconv.Itoa(cmd.Process.Pid)+"/fd") {
			continue // its standard streams, and the listing itself
		}
		kept[name] = true
		if fd < 4 {
			t.Errorf("descriptor %d names %s; the kept descriptors must be above 3", fd, name)
		}
		if kind != "path" {
			t.Errorf("descriptor %d for %s is open for more than naming it", fd, name)
		}
	}
	if len(kept) != 2 || !kept["/proc/cpuinfo"] {
		t.Errorf("the worker holds descriptors for %v; want its own /proc entry and /proc/cpuinfo.\n%s", kept, out)
	}
}
