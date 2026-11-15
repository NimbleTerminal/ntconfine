// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build darwin

package ntconfine

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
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
