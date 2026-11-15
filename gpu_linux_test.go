// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const gpuSocketMarker = "nt-helper-gpusocket"

func init() {
	if len(os.Args) >= 2 && os.Args[1] == gpuSocketMarker {
		gpuSocketWorker(os.Args[2:])
		os.Exit(0)
	}
}

// gpuSocketWorker runs inside a worker confined with a GPU policy. It makes
// the one kind of socket that policy allows and then tries to use it.
// args: the path of a sequenced-packet socket the host listens on, and an
// abstract name to bind.
func gpuSocketWorker(args []string) {
	conn := WorkerConn()
	defer func() { _ = conn.Close() }()
	report := func(name string, err error) {
		if err == nil {
			_, _ = fmt.Fprintf(conn, "%s=true\n", name)
		} else {
			_, _ = fmt.Fprintf(conn, "%s=false: %v\n", name, err)
		}
	}
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_SEQPACKET, 0)
	report("socket", err)
	if err == nil {
		report("connect", syscall.Connect(fd, &syscall.SockaddrUnix{Name: args[0]}))
		report("bind", syscall.Bind(fd, &syscall.SockaddrUnix{Name: args[1]}))
		report("listen", syscall.Listen(fd, 1))
	}
	_, err = syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	report("socket_stream", err)
	_, _ = fmt.Fprintln(conn, "done")
}

// A GPU policy has to let the NVIDIA library create a Unix sequenced-packet
// socket. The worker must not be able to connect it to a socket on this
// machine, whatever the kernel. It can still name the socket and listen,
// which the NVIDIA library does while starting and cannot do without; that
// is checked here so that the exposure is not changed by accident in either
// direction. This runs on a real kernel and needs the NVIDIA device nodes,
// because a GPU policy is refused without them.
func TestLinuxGPUSocketCannotConnect(t *testing.T) {
	if !Probe().GPU {
		t.Skip("no NVIDIA device nodes here; a GPU policy cannot start")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp", "ntc-gpu-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "seq.sock")
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	reached := make(chan struct{}, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			_ = c.Close()
			reached <- struct{}{}
		}
	}()

	pol := DefaultPolicy(exe)
	pol.GPU = true
	h, err := StartHelper(HelperConfig{Policy: pol, WorkerPath: exe, StagePath: exe, Dir: dir,
		WorkerArgs: []string{gpuSocketMarker, path, fmt.Sprintf("@ntc-gpu-%d", os.Getpid())}})
	if err != nil {
		t.Fatalf("StartHelper: %v", err)
	}
	defer func() { _ = h.Close() }()
	got := map[string]string{}
	sc := bufio.NewScanner(h.Conn)
	for sc.Scan() && sc.Text() != "done" {
		name, value, _ := strings.Cut(sc.Text(), "=")
		got[name] = value
	}
	if got["socket"] != "true" {
		t.Fatalf("the worker could not create the socket the NVIDIA library needs: %q (stderr %q)", got["socket"], h.Stderr())
	}
	for _, name := range []string{"bind", "listen"} {
		if got[name] != "true" {
			t.Errorf("%s = %q, but the NVIDIA library needs it to work", name, got[name])
		}
	}
	for _, name := range []string{"connect", "socket_stream"} {
		if !strings.HasPrefix(got[name], "false: operation not permitted") {
			t.Errorf("%s = %q, want it refused with EPERM", name, got[name])
		}
	}
	select {
	case <-reached:
		t.Error("the worker's socket reached a socket on the host")
	default:
	}
}
