// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build darwin || linux

package ntconfine

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"nimbleterminal.dev/ntconfine/pkg/confine"
)

// specDescriptor returns N for the stage argument "fd:N". The spec pipe is
// the last descriptor of the launch contract, so anything above it is
// nothing the host meant the worker to have.
func specDescriptor(arg string) (int, bool) {
	v, ok := strings.CutPrefix(arg, "fd:")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	return n, err == nil && n >= 3
}

func verifyBinaryPlatform(resolved string, st os.FileInfo) error {
	mode := st.Mode()
	if mode.Perm()&0o111 == 0 {
		return fmt.Errorf("ntconfine: binary %s is not executable (mode %04o)", resolved, mode.Perm())
	}
	if mode.Perm()&0o022 != 0 {
		return fmt.Errorf("ntconfine: binary %s is group- or world-writable (mode %04o)", resolved, mode.Perm())
	}
	if mode&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return fmt.Errorf("ntconfine: binary %s has setuid/setgid bit set (mode %v)", resolved, mode)
	}
	if raw, ok := st.Sys().(*syscall.Stat_t); ok {
		euid := os.Geteuid()
		if euid >= 0 && raw.Uid != uint32(euid) && raw.Uid != 0 && !ownerCheckedOutsideNamespace(st) {
			return fmt.Errorf("ntconfine: binary %s has untrusted owner uid %d (want %d or 0)", resolved, raw.Uid, euid)
		}
	}
	dir := filepath.Dir(resolved)
	dirSt, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("ntconfine: stat parent directory %s: %w", dir, err)
	}
	dirMode := dirSt.Mode()
	if dirMode.Perm()&0o002 != 0 && dirMode&os.ModeSticky == 0 {
		return fmt.Errorf("ntconfine: parent directory %s is world-writable without sticky bit (mode %04o)", dir, dirMode.Perm())
	}
	return nil
}

// refuseWritableStage returns an error if a worker under pol could rewrite
// the executable of this stage. The stage runs before any confinement, so
// whoever rewrote it would control every worker started through it later.
// The stage checks this itself so that it holds whatever language the host
// is written in.
func refuseWritableStage(pol Policy) error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("ntconfine: find the stage's executable: %w", err)
	}
	return pol.CheckOutsideWritePaths(self)
}

// Command constructs the confined (or unsandboxed fallback when
// Policy.AllowUnsandboxed is true and OS enforcement is unavailable) *exec.Cmd
// for a worker without starting it or attaching a socketpair. It sets an empty
// environment, a new session with no controlling terminal, and a bounded stderr buffer.
func Command(cfg HelperConfig) (*exec.Cmd, Support, error) {
	cmd, sup, _, _, err := commandWithMode(cfg, false)
	return cmd, sup, err
}

func commandWithMode(cfg HelperConfig, ephemeral bool) (*exec.Cmd, Support, *confine.BoundedBuffer, func(), error) {
	if err := cfg.Policy.Validate(); err != nil {
		return nil, Support{}, nil, nil, err
	}
	workerPath, err := VerifyBinary(cfg.WorkerPath)
	if err != nil {
		return nil, Support{}, nil, nil, err
	}
	sup := Probe()
	// A sandbox that exists but cannot pin the proxy socket is not a reason
	// to run with less: not unsandboxed, and not with a wider network rule.
	// The worker does not start, whatever AllowUnsandboxed says.
	if cfg.Policy.ProxySocket != "" && sup.Available && !sup.ProxySocket {
		return nil, Support{}, nil, nil, fmt.Errorf("%w: this system cannot restrict a worker to one proxy socket (%s)", ErrUnavailable, sup.Detail)
	}
	if cfg.Policy.AllowSignals && sup.Available && !sup.Signals {
		return nil, Support{}, nil, nil, fmt.Errorf("%w: this system cannot keep a worker's signals inside its sandbox (%s)", ErrUnavailable, sup.Detail)
	}
	// A worker that could rewrite this program, or the stage, would have its
	// code run unconfined the next time either starts. The stage is checked
	// here as well as by itself, and before anything runs it: finding out
	// below whether AllowMetadata works does. It is chosen once, and that
	// one is what the probe and the launch run.
	host, err := os.Executable()
	if err != nil {
		return nil, Support{}, nil, nil, fmt.Errorf("ntconfine: find this program's executable: %w", err)
	}
	if err := cfg.Policy.CheckOutsideWritePaths(host); err != nil {
		return nil, Support{}, nil, nil, err
	}
	var stagePath string
	if sup.Available {
		if stagePath, err = stageSelected(cfg); err != nil {
			return nil, Support{}, nil, nil, err
		}
	}
	if cfg.Policy.AllowMetadata && sup.Available {
		if err := probeMetadata(cfg, stagePath); err != nil {
			return nil, Support{}, nil, nil, err
		}
	}
	// The same holds for the GPU: where it cannot be granted under the
	// sandbox, the answer is not to run without the sandbox.
	if cfg.Policy.GPU && sup.Available && !sup.GPU {
		return nil, Support{}, nil, nil, errNoGPU
	}
	if cfg.Dir != "" {
		if err := confine.ValidateCleanAbsPath(cfg.Dir); err != nil {
			return nil, Support{}, nil, nil, err
		}
	} else if cfg.Policy.GPU {
		// Without a readable working directory a process that touches the
		// GPU dies at start-up with no message. Say why instead.
		return nil, Support{}, nil, nil, errors.New("ntconfine: a policy that grants the GPU needs HelperConfig.Dir set to a directory the worker may read")
	}
	enforced := sup.Available
	var (
		cmd     *exec.Cmd
		cleanup func()
	)
	if enforced {
		cmd, cleanup, err = helperCommand(cfg, stagePath, workerPath, ephemeral)
		if err != nil {
			return nil, Support{}, nil, nil, err
		}
	} else {
		if !cfg.Policy.AllowUnsandboxed {
			return nil, Support{}, nil, nil, ErrUnavailable
		}
		sup = Support{
			Available: false,
			Mechanism: MechanismNone,
			Detail:    "OS sandbox enforcement unavailable; running unsandboxed (AllowUnsandboxed=true)",
		}
		cmd = exec.Command(workerPath, cfg.WorkerArgs...)
		if len(cfg.ExtraFiles) > 0 {
			cmd.ExtraFiles = slices.Clone(cfg.ExtraFiles)
		}
	}
	stderr := confine.NewBoundedBuffer(confine.MaxStderrBytes)
	cmd.Stderr = stderr
	cmd.Env = []string{}
	cmd.Dir = cfg.Dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = helperWaitDelay
	return cmd, sup, stderr, cleanup, nil
}

// StartHelper starts the worker process before the host locks itself down.
// On Unix, the worker receives its connection socket on fd 3 (followed by any
// cfg.ExtraFiles), an empty environment, a new session with no controlling
// terminal, bounded stderr capture, and OS confinement defined by cfg.Policy.
func StartHelper(cfg HelperConfig) (*Helper, error) {
	cmd, sup, stderr, cleanup, err := commandWithMode(cfg, true)
	if err != nil {
		return nil, err
	}
	enforced := sup.Available
	extraFiles := cmd.ExtraFiles
	callerCount := len(cfg.ExtraFiles)
	defer func() {
		// Close internal stage pipe fds attached after cfg.ExtraFiles.
		for i := callerCount; i < len(extraFiles); i++ {
			if f := extraFiles[i]; f != nil {
				_ = f.Close()
			}
		}
	}()

	fds, err := socketpairCloexec()
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}
	// Put the host's descriptor into non-blocking mode before wrapping with
	// os.NewFile so Go registers it with the runtime netpoller (enabling real
	// read/write deadlines and allowing Close to interrupt a blocked Read).
	if err := syscall.SetNonblock(fds[0], true); err != nil {
		_ = syscall.Close(fds[0])
		_ = syscall.Close(fds[1])
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}
	ours := os.NewFile(uintptr(fds[0]), "confine-helper")
	theirs := os.NewFile(uintptr(fds[1]), "confine-helper-child")
	defer func() { _ = theirs.Close() }()

	cmd.ExtraFiles = append([]*os.File{theirs}, extraFiles...)

	if err := cmd.Start(); err != nil {
		_ = ours.Close()
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}
	waitExit, err := openExitWatch(cmd.Process.Pid)
	if err != nil {
		killHelperProcess(cmd.Process)
		_ = cmd.Wait()
		_ = ours.Close()
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}
	return &Helper{
		Conn:     ours,
		cmd:      cmd,
		stderr:   stderr,
		cleanup:  cleanup,
		enforced: enforced,
		support:  sup,
		waitExit: waitExit,
	}, nil
}

// InheritableFD duplicates the host's socket descriptor without O_CLOEXEC so it
// can survive a macOS main-process sandbox-exec re-exec. Because the returned
// descriptor lacks O_CLOEXEC, callers must invoke InheritableFD immediately
// before syscall.Exec without starting other child processes in between.
func (h *Helper) InheritableFD() (int, error) {
	if h == nil {
		return 0, ErrUnavailable
	}
	f, ok := h.Conn.(*os.File)
	if !ok || f == nil {
		return 0, ErrUnavailable
	}
	return syscall.Dup(int(f.Fd()))
}

// onSignalHelperGroup, when set in tests, observes each process-group kill
// before SIGKILL is sent.
var onSignalHelperGroup func(pid int)

func killHelperProcess(p *os.Process) {
	if p == nil || p.Pid <= 0 {
		return
	}
	// Setsid makes the helper process the leader of its own process group
	// (pgid == pid), so signaling -pid terminates any forked grandchildren too.
	if hook := onSignalHelperGroup; hook != nil {
		hook(p.Pid)
	}
	_ = syscall.Kill(-p.Pid, syscall.SIGKILL)
	_ = p.Kill()
}

// sweepHelperGroup kills whatever is left of the process group the worker
// led. It runs once the worker has exited and before cmd.Wait reaps its zombie.
func sweepHelperGroup(pid int) {
	if pid > 0 {
		if hook := onSignalHelperGroup; hook != nil {
			hook(pid)
		}
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	}
}

// KillHelper terminates a worker process (and its process group) by PID.
// Call it only while neither Helper.Wait nor Helper.Close has been called and
// the worker has not been reaped: once it has, the PID and the group may belong
// to an unrelated process. Prefer Helper.Close.
func KillHelper(pid int) {
	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

// WorkerConn returns the worker side's connection to the host (fd 3 on Unix).
func WorkerConn() io.ReadWriteCloser {
	return os.NewFile(3, "socket")
}
