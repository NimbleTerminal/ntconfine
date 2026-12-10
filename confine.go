// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

// Package ntconfine launches, restricts, supervises, and terminates OS-confined
// worker subprocesses on Linux (Landlock + seccomp-bpf + rlimits) and macOS
// (sandbox-exec SBPL), failing closed when OS enforcement is required and
// unavailable.
package ntconfine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"nimbleterminal.dev/ntconfine/pkg/confine"
)

var helperWaitDelay = 2 * time.Second

const (
	// StageArg is the CLI flag passed to ntconfine-stage before the spec token or "fd:<N>".
	StageArg = confine.StageArg

	// SpecVersion is the wire version of StageSpec.
	SpecVersion = confine.SpecVersion

	// DefaultStageBinary is the default standalone stage executable name.
	DefaultStageBinary = "ntconfine-stage"
)

// ErrUnavailable means this machine cannot enforce the requested OS sandbox policy.
var ErrUnavailable = confine.ErrUnavailable

// ErrCgoStage means the Linux stage process is linked with cgo. The stage
// confines every thread of its own process, which the Go runtime only supports
// in a program built without cgo. Build ./cmd/ntconfine-stage with
// CGO_ENABLED=0 and name it in HelperConfig.StagePath, or place it beside the
// host binary and leave StagePath empty.
var ErrCgoStage = errors.New("ntconfine: the stage binary is linked with cgo and cannot confine its threads; build ./cmd/ntconfine-stage with CGO_ENABLED=0 and use it as the stage")

// Mechanism names the OS sandbox mechanism used to confine a worker process.
type Mechanism = confine.Mechanism

const (
	MechanismNone        = confine.MechanismNone
	MechanismLandlock    = confine.MechanismLandlock
	MechanismSandboxExec = confine.MechanismSandboxExec
)

// Support describes the OS sandbox enforcement capability of the current host
// or of a running Helper.
type Support = confine.Support

// Policy defines the OS confinement for a worker subprocess.
// The zero value is closed: no paths are readable, writable, or executable,
// network and terminal access are denied, and OS enforcement is required.
type Policy = confine.Policy

// StageSpec is the language-neutral launch specification passed to ntconfine-stage.
type StageSpec = confine.StageSpec

// EncodeStageSpec serializes spec as JSON and encodes it as raw URL-safe base64.
var EncodeStageSpec = confine.EncodeStageSpec

// DecodeStageSpec decodes a raw URL-safe base64 StageSpec token.
var DecodeStageSpec = confine.DecodeStageSpec

// HideCommandLine overwrites the arguments this process was started with, so
// that no other process, a confined worker included, can read them, while
// os.Args keeps copies. On macOS every process of a user can read the command
// line of every other, and no sandbox profile refuses it. Call it first thing
// in main, before parsing flags: a string taken from the arguments earlier
// reads as zero bytes afterwards. It returns whether the arguments are hidden.
// See confine.HideCommandLine for the details and limits.
var HideCommandLine = confine.HideCommandLine

// DefaultPolicy returns the standard worker policy for helperBin reading from
// readPaths (such as a private staging directory and any resolved input file).
// WritePaths is nil and AllowUnsandboxed is false.
func DefaultPolicy(helperBin string, readPaths ...string) Policy {
	reads := slices.Clone(DefaultLibPaths())
	for _, p := range readPaths {
		if p != "" {
			reads = append(reads, p)
		}
	}
	execs := slices.Clone(DefaultExecPaths())
	if helperBin != "" {
		execs = append(execs, helperBin)
	}
	return Policy{
		ReadPaths:        reads,
		WritePaths:       nil,
		ExecPaths:        execs,
		AllowUnsandboxed: false,
	}
}

// HelperConfig configures how StartHelper or Command launches a confined worker.
type HelperConfig struct {
	Policy     Policy
	WorkerPath string     // path to worker executable
	WorkerArgs []string   // arguments passed to worker
	StagePath  string     // stage binary on Linux; defaults to ResolveSibling(DefaultStageBinary)
	StageArgs  []string   // optional prefix args before StageArg
	ExtraFiles []*os.File // optional additional inherited descriptors (starting after fd 3 in StartHelper or at fd 3 in Command)
	// Dir is the worker's working directory. Empty means the host's own,
	// which the worker usually may not read. A worker whose policy grants
	// the GPU must be given a directory it may read here.
	Dir string
}

// Helper is a running worker subprocess supervised by the host.
type Helper struct {
	Conn      io.ReadWriteCloser
	cmd       *exec.Cmd
	stderr    *confine.BoundedBuffer
	cleanup   func()
	closeOnce sync.Once
	closeErr  error
	enforced  bool
	support   Support

	waitMu   sync.Mutex
	waitDone chan struct{} // closed once the worker has been reaped
	waitOnce sync.Once
	waitErr  error       // what cmd.Wait returned; read only after waitDone is closed
	waitExit func() bool // blocks until the worker has exited without reaping it; nil when unavailable
	zombie   bool        // guarded by waitMu: true once exit was observed or cmd.Wait returned
}

// PID returns the ID of the process the host started for the worker. That is
// the worker itself, but on Linux under Policy.AllowMetadata it is the stage
// process that waits for the worker outside its namespaces: a signal sent to
// it is passed on to the worker, and it ends as the worker ended, so it can
// be signalled and waited for as the worker. SIGSTOP alone stops it and not
// the worker.
//
// Do not signal this PID after Wait or Close has been called: the worker is
// reaped as soon as it exits, after which the ID and its process group may
// belong to an unrelated process. Use Helper.Close to stop a worker.
func (h *Helper) PID() int {
	if h == nil || h.cmd == nil || h.cmd.Process == nil {
		return 0
	}
	return h.cmd.Process.Pid
}

// Enforced reports whether OS sandbox confinement was applied to this worker.
func (h *Helper) Enforced() bool {
	if h == nil {
		return false
	}
	return h.enforced
}

// Support reports the OS sandbox mechanism applied to this worker.
func (h *Helper) Support() Support {
	if h == nil {
		return Support{Mechanism: MechanismNone}
	}
	return h.support
}

// Stderr returns bounded, control-stripped standard error output captured from
// the stage or worker process.
func (h *Helper) Stderr() string {
	if h == nil || h.stderr == nil {
		return ""
	}
	return h.stderr.String()
}

// exited returns the channel that is closed once the worker has been reaped.
func (h *Helper) exited() chan struct{} {
	h.waitMu.Lock()
	defer h.waitMu.Unlock()
	if h.waitDone == nil {
		h.waitDone = make(chan struct{})
	}
	return h.waitDone
}

// reap starts, once, the goroutine that waits for the worker process, and
// returns the channel closed when it has been reaped. The caller has checked
// that h.cmd.Process is set.
func (h *Helper) reap() <-chan struct{} {
	done := h.exited()
	h.waitOnce.Do(func() {
		pid := h.cmd.Process.Pid
		go func() {
			defer close(done)
			// Observe exit before reaping (waitid WNOWAIT on Linux, kqueue
			// EVFILT_PROC on macOS). While the worker remains an unreaped
			// zombie its PID cannot be assigned to another process, so
			// sweeping its process group here cannot hit an unrelated process
			// and also stops in-group children holding stderr open before
			// cmd.Wait drains I/O.
			observed := false
			if h.waitExit != nil {
				observed = h.waitExit()
			} else {
				observed = waitForExitWithoutReap(pid)
			}
			if observed {
				h.waitMu.Lock()
				h.zombie = true
				sweepHelperGroup(pid)
				h.waitMu.Unlock()
			}
			err := h.cmd.Wait()
			h.waitMu.Lock()
			h.zombie = true
			h.waitMu.Unlock()
			// An escaped out-of-group descendant that kept stderr open past
			// WaitDelay causes cmd.Wait to return exec.ErrWaitDelay even
			// after exit status 0. Wait reports how the worker itself ended.
			if errors.Is(err, exec.ErrWaitDelay) && h.cmd.ProcessState != nil && h.cmd.ProcessState.Success() {
				err = nil
			}
			h.waitErr = err
		}()
	})
	return done
}

// Wait blocks until the worker process has exited and been reaped, or until
// ctx is done. It reports how the worker ended as exec.Cmd.Wait does: a nil
// error for exit status 0, an *exec.ExitError otherwise, with the state
// returned in both cases. When ctx is done first, Wait returns ctx.Err() and
// leaves the worker running; call Close to stop it.
//
// Once Wait or Close has been called, any process left in the worker's process
// group is killed as soon as the worker exits, before the worker is reaped. If
// a process outside that group keeps standard error open after the worker
// exits, Wait waits up to two seconds for standard error before returning.
//
// Like os/exec.Cmd, Helper owns waiting on the process it started (the host
// must not ignore SIGCHLD or reap children elsewhere with a blanket wait), and
// because Wait starts reaping in the background even when ctx ends first, do
// not signal Helper.PID directly after calling Wait; use Close. Wait may be
// called more than once and from several goroutines, before or after Close;
// every call reports the same result.
func (h *Helper) Wait(ctx context.Context) (*os.ProcessState, error) {
	if h == nil || h.cmd == nil || h.cmd.Process == nil {
		return nil, ErrUnavailable
	}
	done := h.reap()
	select {
	case <-done:
		return h.cmd.ProcessState, h.waitErr
	default:
	}
	select {
	case <-done:
		return h.cmd.ProcessState, h.waitErr
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Close closes the worker connection and terminates and reaps the worker process.
func (h *Helper) Close() error {
	if h == nil {
		return nil
	}
	h.closeOnce.Do(func() {
		if h.Conn != nil {
			h.closeErr = h.Conn.Close()
		}
		if h.cmd != nil && h.cmd.Process != nil {
			// Signal only while the worker has not yet exited and been swept.
			// When exit observation is active, holding waitMu ensures cmd.Wait
			// cannot begin reaping the zombie until killHelperProcess returns.
			h.waitMu.Lock()
			if !h.zombie {
				killHelperProcess(h.cmd.Process)
			}
			h.waitMu.Unlock()
			<-h.reap()
		}
		if h.cleanup != nil {
			h.cleanup()
		}
	})
	return h.closeErr
}

// ResolveSibling resolves a binary by bare name in the same directory as the
// current executable (after resolving symlinks on os.Executable()), and verifies
// its ownership and permissions with VerifyBinary. It never searches $PATH.
func ResolveSibling(name string) (string, error) {
	candidate, err := siblingPath(name)
	if err != nil {
		return "", err
	}
	return VerifyBinary(candidate)
}

// siblingPath returns the path of the binary with that bare name beside the
// current executable, without resolving it: the name may itself be a
// symbolic link, and whoever checks what a worker could do to the binary
// needs the links that lead to it (Policy.CheckOutsideWritePaths).
func siblingPath(name string) (string, error) {
	if name == "" || name != filepath.Base(name) || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return "", fmt.Errorf("ntconfine: invalid sibling binary name %q", name)
	}
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
		name += ".exe"
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exe), name), nil
}

// VerifyBinary resolves symlinks on path and checks that it is a regular
// executable file with safe ownership and permissions (not group- or
// world-writable, not setuid/setgid, owned by the current effective UID or root,
// and in a non-world-writable or sticky directory on Unix).
func VerifyBinary(path string) (string, error) {
	if err := confine.ValidateCleanAbsPath(path); err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("ntconfine: resolve binary %s: %w", path, err)
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("ntconfine: stat binary %s: %w", resolved, err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("ntconfine: binary %s is not a regular file", resolved)
	}
	if err := verifyBinaryPlatform(resolved, st); err != nil {
		return "", err
	}
	return resolved, nil
}
