// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

func hostEnvReader(targets map[string]int, argvMarker, secret string) {
	conn := WorkerConn()
	defer func() { _ = conn.Close() }()
	for name, pid := range targets {
		dir := "/proc/" + strconv.Itoa(pid)
		if b, err := os.ReadFile(dir + "/cmdline"); err != nil {
			_, _ = fmt.Fprintf(conn, "%s_argv=%v\n", name, err)
		} else {
			_, _ = fmt.Fprintf(conn, "%s_argv=%v\n", name, bytes.Contains(b, []byte(argvMarker)))
		}
		if b, err := os.ReadFile(dir + "/environ"); err != nil {
			_, _ = fmt.Fprintf(conn, "%s_env=%v\n", name, err)
		} else {
			_, _ = fmt.Fprintf(conn, "%s_env=read %d bytes, secret %v\n", name, len(b), bytes.Contains(b, []byte(secret)))
		}
	}
	_, _ = fmt.Fprintln(conn, "done")
}

// Even with /proc readable, a confined worker cannot read the environment of
// a process outside its sandbox: that needs ptrace access, which Landlock
// refuses. The command line is readable, as it is to every user.
func TestWorkerCannotReadTheEnvironmentOfAProcessOutsideItsSandbox(t *testing.T) {
	requireSandbox(t)
	if !Probe().HostEnvironmentHidden {
		t.Fatal("Probe().HostEnvironmentHidden is false with Landlock available")
	}
	m := newHostEnvMarkers()
	pid := startHostEnvVictim(t, m, false)
	pol := DefaultPolicy(mustExecutable(t))
	pol.ReadPaths = append(pol.ReadPaths, "/proc")
	got := readHostEnv(t, pol, m, map[string]int{"victim": pid})
	refused := "open /proc/" + strconv.Itoa(pid) + "/environ: permission denied"
	if got["victim_argv"] != "true" {
		t.Errorf("victim_argv = %q, want the command line readable (all: %v)", got["victim_argv"], got)
	}
	if got["victim_env"] != refused {
		t.Errorf("victim_env = %q, want %q (all: %v)", got["victim_env"], refused, got)
	}
	if !strings.HasSuffix(got["host_env"], "permission denied") {
		t.Errorf("host_env = %q, want it refused (all: %v)", got["host_env"], got)
	}
}
