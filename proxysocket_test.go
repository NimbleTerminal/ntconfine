// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build unix

package ntconfine

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const proxySocketMarker = "nt-helper-proxysocket"

// proxySocketWorker runs inside the confined worker. It tries every way out
// it can think of and reports each attempt to the host over fd 3 as
// "name=true" (it worked) or "name=false: reason".
//
// args: the proxy socket, another Unix socket, a loopback TCP address, a path
// where it may try to create a socket of its own, and (Linux) the name of an
// abstract Unix socket the host is listening on.
func proxySocketWorker(args []string) {
	conn := WorkerConn()
	defer func() { _ = conn.Close() }()
	report := func(name string, err error) {
		if err == nil {
			_, _ = fmt.Fprintf(conn, "%s=true\n", name)
		} else {
			_, _ = fmt.Fprintf(conn, "%s=false: %v\n", name, err)
		}
	}
	// dial connects and reads the listener's greeting, so "true" means data
	// actually crossed, not just that connect returned.
	dial := func(network, addr string) error {
		c, err := net.DialTimeout(network, addr, 2*time.Second)
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, "hello") {
			return errors.New("no greeting")
		}
		return nil
	}
	proxy, other, tcpAddr, mine := args[0], args[1], args[2], args[3]

	report("proxy", dial("unix", proxy))
	report("proxy_again", dial("unix", proxy))
	report("other_unix", dial("unix", other))
	report("tcp", dial("tcp", tcpAddr))

	udp, err := net.Dial("udp", tcpAddr)
	if err == nil {
		_, err = udp.Write([]byte("x"))
		_ = udp.Close()
	}
	report("udp", err)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		_ = l.Close()
	}
	report("listen_tcp", err)

	ul, err := net.Listen("unix", mine)
	if err == nil {
		_ = ul.Close()
	}
	report("listen_unix", err)

	// A datagram Unix socket could address any path with sendto.
	dg, err := net.Dial("unixgram", other)
	if err == nil {
		_ = dg.Close()
	}
	report("unix_datagram", err)

	for name, extra := range platformSocketEscapes(args[4]) {
		report(name, extra)
	}
	_, _ = fmt.Fprintln(conn, "done")
}

func startGreeter(t *testing.T, network, addr string) net.Listener {
	t.Helper()
	l, err := net.Listen(network, addr)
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
			_, _ = c.Write([]byte("hello from " + addr + "\n"))
			_ = c.Close()
		}
	}()
	return l
}

// runProxySocketWorker launches the worker under pol and returns its report.
func runProxySocketWorker(t *testing.T, pol Policy, args ...string) map[string]string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// On Linux the test binary is also the stage that locks the process down.
	h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe, WorkerArgs: append([]string{proxySocketMarker}, args...)})
	if err != nil {
		t.Fatalf("StartHelper: %v", err)
	}
	defer func() { _ = h.Close() }()
	got := map[string]string{}
	sc := bufio.NewScanner(h.Conn)
	for sc.Scan() {
		if sc.Text() == "done" {
			return got
		}
		name, value, _ := strings.Cut(sc.Text(), "=")
		got[name] = value
	}
	t.Fatalf("worker ended without finishing its report; got %v", got)
	return nil
}

func proxySocketFixture(t *testing.T) (pol Policy, args []string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// A Unix socket path must be short; t.TempDir is too deep on macOS.
	dir, err := os.MkdirTemp("/tmp", "ntc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	proxy, other := filepath.Join(dir, "proxy.sock"), filepath.Join(dir, "other.sock")
	startGreeter(t, "unix", proxy)
	startGreeter(t, "unix", other)
	tcp := startGreeter(t, "tcp", "127.0.0.1:0")
	return DefaultPolicy(exe), []string{proxy, other, tcp.Addr().String(), filepath.Join(dir, "mine.sock"), startAbstractGreeter(t)}
}

// With a proxy socket in the policy, that socket is the worker's only way
// out. This runs against the real OS sandbox on Linux and macOS.
func TestProxySocketIsTheOnlyWayOut(t *testing.T) {
	sup := Probe()
	if !sup.Available {
		if os.Getenv("NTCONFINE_REQUIRE_SANDBOX") == "1" {
			t.Fatal("OS enforcement unavailable here (NTCONFINE_REQUIRE_SANDBOX=1)")
		}
		t.Skip("OS enforcement unavailable here")
	}
	pol, args := proxySocketFixture(t)
	pol.ProxySocket = args[0]

	if !sup.ProxySocket {
		// A sandbox that cannot pin the socket must refuse, not run with a
		// wider rule or with none. AllowUnsandboxed does not change that.
		for _, allow := range []bool{false, true} {
			pol.AllowUnsandboxed = allow
			exe, _ := os.Executable()
			_, _, err := Command(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe})
			if !errors.Is(err, ErrUnavailable) {
				t.Errorf("AllowUnsandboxed=%v: Command = %v, want ErrUnavailable (%s)", allow, err, sup.Detail)
			}
		}
		t.Skipf("this system cannot pin a proxy socket (%s); refusal verified", sup.Detail)
	}

	got := runProxySocketWorker(t, pol, args...)
	if got["proxy"] != "true" || got["proxy_again"] != "true" {
		t.Errorf("the worker could not use its proxy socket: %q, %q", got["proxy"], got["proxy_again"])
	}
	delete(got, "proxy")
	delete(got, "proxy_again")
	if len(got) < 6 {
		t.Fatalf("the worker reported only %d escape attempts: %v", len(got), got)
	}
	for name, result := range got {
		if !strings.HasPrefix(result, "false") {
			t.Errorf("escape %q succeeded: %s", name, result)
		}
	}
	if _, err := os.Stat(args[3]); err == nil {
		t.Error("the worker created a socket file of its own")
	}
}

// Without a proxy socket in the policy the worker reaches nothing, the proxy
// socket included. This is the perimeter as it was before the field existed.
func TestNoProxySocketMeansNoNetwork(t *testing.T) {
	if !Available() {
		t.Skip("OS enforcement unavailable here")
	}
	pol, args := proxySocketFixture(t)
	got := runProxySocketWorker(t, pol, args...)
	if len(got) < 8 {
		t.Fatalf("the worker reported only %d attempts: %v", len(got), got)
	}
	for name, result := range got {
		if !strings.HasPrefix(result, "false") {
			t.Errorf("%q succeeded with no proxy socket in the policy: %s", name, result)
		}
	}
}
