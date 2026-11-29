// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build darwin

package ntconfine

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"nimbleterminal.dev/ntconfine/pkg/confine"
)

// greeter listens on a Unix socket and sends each client a line naming itself.
func greeter(t *testing.T, path string) {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("hello from " + filepath.Base(path) + "\n"))
			_ = c.Close()
		}
	}()
}

// nc runs /usr/bin/nc confined by pol and returns what it printed and
// whether it exited successfully.
func nc(t *testing.T, pol Policy, args ...string) (string, bool) {
	t.Helper()
	cmd, _, err := Command(HelperConfig{Policy: pol, WorkerPath: "/usr/bin/nc", WorkerArgs: args})
	if err != nil {
		t.Fatalf("Command: %v", err)
	}
	out, err := cmd.Output()
	return string(out), err == nil
}

func TestDarwinProxySocketProfile(t *testing.T) {
	closed := HelperPolicy(DefaultPolicy("/usr/bin/nc"))
	if strings.Contains(closed, "network-outbound") || !strings.Contains(closed, "(deny network*)") {
		t.Fatalf("a policy without a proxy socket opens the network:\n%s", closed)
	}
	pol := DefaultPolicy("/usr/bin/nc")
	pol.ProxySocket = "/tmp/ntc-test/proxy.sock"
	sbpl := HelperPolicy(pol)
	// /tmp is a symlink to /private/tmp, and the profile must name the real path.
	allow := `(allow network-outbound (remote unix-socket (path-literal "/private/tmp/ntc-test/proxy.sock")))`
	deny := "(deny network*)"
	if !strings.Contains(sbpl, allow) {
		t.Fatalf("profile lacks the single-socket rule %s:\n%s", allow, sbpl)
	}
	if strings.Index(sbpl, allow) < strings.Index(sbpl, deny) {
		t.Error("the allow rule comes before (deny network*), which would override it")
	}
	if n := strings.Count(sbpl, "network-"); n != 1 {
		t.Errorf("profile has %d network rules besides the blanket deny, want exactly 1:\n%s", n, sbpl)
	}
}

func TestDarwinProxySocketIsTheOnlyWayOut(t *testing.T) {
	if !Available() {
		t.Skip("sandbox-exec unavailable")
	}
	if _, err := os.Stat("/usr/bin/nc"); err != nil {
		t.Skip("no /usr/bin/nc")
	}
	// A Unix socket path must be short; t.TempDir is too deep on macOS.
	dir, err := os.MkdirTemp("/tmp", "ntc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	proxy, other := filepath.Join(dir, "proxy.sock"), filepath.Join(dir, "other.sock")
	greeter(t, proxy)
	greeter(t, other)
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcp.Close() }()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("hello from tcp\n"))
			_ = c.Close()
		}
	}()
	port := strconv.Itoa(tcp.Addr().(*net.TCPAddr).Port)

	closed := DefaultPolicy("/usr/bin/nc")
	open := DefaultPolicy("/usr/bin/nc")
	open.ProxySocket = proxy

	// The test itself can reach all three, so a denial below is the sandbox's.
	for _, addr := range [][2]string{{"unix", proxy}, {"unix", other}, {"tcp", tcp.Addr().String()}} {
		c, err := net.Dial(addr[0], addr[1])
		if err != nil {
			t.Fatalf("unconfined dial of %s failed: %v", addr[1], err)
		}
		_ = c.Close()
	}

	if out, _ := nc(t, closed, "-U", proxy); strings.Contains(out, "hello") {
		t.Errorf("with no proxy socket in the policy, the worker reached one: %q", out)
	}
	if out, ok := nc(t, open, "-U", proxy); !ok || out != "hello from proxy.sock\n" {
		t.Errorf("worker could not reach its proxy socket: %q (ok=%v)", out, ok)
	}
	if out, ok := nc(t, open, "-U", other); ok || strings.Contains(out, "hello") {
		t.Errorf("worker reached a Unix socket other than its proxy socket: %q", out)
	}
	if out, ok := nc(t, open, "-w", "2", "127.0.0.1", port); ok || strings.Contains(out, "hello") {
		t.Errorf("worker reached loopback TCP: %q", out)
	}
	if out, ok := nc(t, open, "-w", "2", "-u", "127.0.0.1", port); ok && strings.Contains(out, "hello") {
		t.Errorf("worker used UDP: %q", out)
	}
	// It cannot listen, on TCP or on a new Unix socket.
	if _, ok := nc(t, open, "-l", "127.0.0.1", "0"); ok {
		t.Error("worker could listen on TCP")
	}
	if _, ok := nc(t, open, "-l", "-U", filepath.Join(dir, "mine.sock")); ok {
		t.Error("worker could listen on a Unix socket of its own")
	}
	if _, err := os.Stat(filepath.Join(dir, "mine.sock")); err == nil {
		t.Error("worker created a socket file")
	}
}

func TestDarwinProbeReportsProxySocketSupport(t *testing.T) {
	if sup := Probe(); sup.Available && !sup.ProxySocket {
		t.Errorf("Probe = %+v; macOS with sandbox-exec can pin a proxy socket", sup)
	}
}

// The profile grants the worker its writable paths and its proxy socket by
// their real paths, so "the socket is outside every writable path" has to be
// judged on real paths too. /tmp is a symlink to /private/tmp: a host that
// spells one of the two the other way must be refused, or the worker could
// put a socket of its choosing where its proxy socket was.
func TestDarwinProxySocketInsideAWritablePathBySymlinkIsRefused(t *testing.T) {
	if !Available() {
		t.Skip("sandbox-exec unavailable")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp", "ntc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if !strings.HasPrefix(dir, "/tmp/") {
		t.Fatalf("temporary directory %q is not under /tmp", dir)
	}
	real := "/private" + dir
	cases := []struct {
		name          string
		write, socket string
		refused       bool
	}{
		{"writable path written resolved", real, dir + "/proxy.sock", true},
		{"socket written resolved", dir, real + "/proxy.sock", true},
		{"socket in a directory under the writable path", real, dir + "/sub/proxy.sock", true},
		{"socket beside the writable path", real + "/w", dir + "/proxy.sock", false},
	}
	if cs, err := syscall.Pathconf(real, darwinCaseSensitive); err == nil && cs == 0 {
		cases = append(cases,
			struct {
				name          string
				write, socket string
				refused       bool
			}{"writable path differs in case", strings.ToUpper(real), dir + "/proxy.sock", true},
			struct {
				name          string
				write, socket string
				refused       bool
			}{"nonexistent writable subdir differs in case", real + "/Sub", dir + "/sub/proxy.sock", true},
		)
	}
	for _, c := range cases {
		pol := DefaultPolicy(exe)
		pol.WritePaths = []string{c.write}
		pol.ProxySocket = c.socket
		if err := pol.Validate(); err != nil {
			t.Fatalf("%s: the policy as written must pass Validate, or this tests nothing: %v", c.name, err)
		}
		_, _, err := Command(HelperConfig{Policy: pol, WorkerPath: exe, WorkerArgs: []string{sleepMarker}})
		if refused := err != nil; refused != c.refused {
			t.Errorf("%s: Command = %v, want refused=%v", c.name, err, c.refused)
		}
		// The stage, which the Rust client goes through, must refuse too.
		proc, err := confine.StartStage(exe, nil, confine.StageSpec{Version: SpecVersion, Policy: pol, WorkerPath: exe, WorkerArgs: []string{stderrMarker}})
		if err != nil {
			t.Fatalf("%s: StartStage: %v", c.name, err)
		}
		line, _ := bufio.NewReader(proc.Conn).ReadString('\n')
		if started := line == "ready\n"; started == c.refused {
			t.Errorf("%s: through the stage the worker started=%v, want refused=%v; stderr %q", c.name, started, c.refused, proc.Stderr())
		}
		_ = proc.Close()
	}
}

// Finding a writable path's real path must not wait on it. Opening a named
// pipe to read waits for someone to write to it, so a writable path that is
// one, as a host might give a worker to write its log to, once kept a worker
// from ever starting. Nor may the check become the pipe's reader, even for a
// moment: a writer would take that for someone listening.
func TestDarwinWritablePathThatIsANamedPipeDoesNotBlock(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "log.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	pol := Policy{WritePaths: []string{fifo}, ProxySocket: filepath.Join(dir, "elsewhere", "proxy.sock")}
	done := make(chan error, 1)
	go func() { done <- proxySocketOutsideWritePaths(pol) }()
	// A writer that does not wait finds no reader on the pipe, unless the
	// check has opened it.
	deadline := time.Now().Add(2 * time.Second)
	for {
		w, err := syscall.Open(fifo, syscall.O_WRONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err == nil {
			_ = syscall.Close(w) // which also lets a waiting reader go
			t.Fatal("the check opened the named pipe to read")
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("a socket beside the named pipe was refused: %v", err)
			}
			return
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the check is still waiting on the named pipe")
		}
		time.Sleep(time.Millisecond)
	}
}

// A writable path that is the proxy socket itself is refused however it is
// spelled. A socket cannot be opened to ask for its real path, so its
// directory is asked instead; the data volume's own name for the directory
// (/System/Volumes/Data/private/tmp for /private/tmp) once hid the match.
func TestDarwinProxySocketNamedAsAWritablePathIsRefused(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ntc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(real, "proxy.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	names := []string{socket, filepath.Join(dir, "proxy.sock")}
	if volume := "/System/Volumes/Data" + socket; sameFileAt(volume, socket) {
		names = append(names, volume)
	} else {
		t.Logf("%s is not another name for the socket here", volume)
	}
	for _, write := range names {
		if err := proxySocketOutsideWritePaths(Policy{WritePaths: []string{write}, ProxySocket: socket}); err == nil {
			t.Errorf("writable path %s is the proxy socket %s, and was not refused", write, socket)
		}
	}
}

// sameFileAt reports whether both paths exist and name one file.
func sameFileAt(a, b string) bool {
	x, errA := os.Stat(a)
	y, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(x, y)
}
