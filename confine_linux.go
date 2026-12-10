// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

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
	"sync"
	"syscall"
	"unsafe"

	"nimbleterminal.dev/ntconfine/pkg/confine"
)

// Syscall numbers and flags used only on Linux. The Landlock rights, ABI
// thresholds, and rlimit defaults live in landlock_rights.go so every platform
// can check them and render them into SECURITY.md.
const (
	sysLandlockCreateRuleset = 444
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	landlockCreateRulesetVersion = 1 << 0
	landlockRulePathBeneath      = 1

	prSetNoNewPrivs = 38
	fSetPipeSz      = 1031 // F_SETPIPE_SZ
	oPath           = 0x200000

	sysCloseRange     = 436    // close_range(2), the same number on amd64 and arm64
	closeRangeCloexec = 1 << 2 // CLOSE_RANGE_CLOEXEC

	rlimitNproc = 6
)

type rulesetAttr struct {
	handledAccessFS  uint64
	handledAccessNet uint64
	scoped           uint64
}

type pathBeneathAttr struct {
	allowedAccess uint64
	parentFD      int32
	_             [4]byte
}

func landlockABI() int {
	v, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0
	}
	return int(v)
}

func socketpairCloexec() ([2]int, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOSYS) {
		syscall.ForkLock.RLock()
		fds, err = syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err == nil {
			syscall.CloseOnExec(fds[0])
			syscall.CloseOnExec(fds[1])
		}
		syscall.ForkLock.RUnlock()
	}
	return fds, err
}

var availableOnce = sync.OnceValue(func() bool { return landlockABI() >= minLandlockABI })

// Available reports whether the running Linux kernel supports Landlock ABI 3
// or newer (Linux 6.2+).
func Available() bool { return availableOnce() }

// Probe reports the Linux Landlock + seccomp capability of the current host.
func Probe() Support {
	abi := landlockABI()
	if abi >= minLandlockABI {
		capped := min(abi, len(fsMaskForABI)-1)
		detail := fmt.Sprintf("Linux Landlock ABI v%d + seccomp-bpf (TSYNC; FS_TRUNCATE + seccomp truncate/O_TRUNC filter)", capped)
		return Support{
			Available:   true,
			Mechanism:   MechanismLandlock,
			LandlockABI: capped,
			ProxySocket: capped >= resolveUnixMinABI,
			Signals:     capped >= scopeMinABI,
			GPU:         len(gpuDeviceNodes()) > 0,
			// Reading another process's environment needs ptrace access
			// to it, and Landlock refuses that for any process outside
			// the worker's own sandbox.
			HostEnvironmentHidden: true,
			Deprecated:            false,
			Detail:                detail,
		}
	}
	detail := "Linux Landlock is unavailable on this kernel"
	if abi >= 1 {
		detail = fmt.Sprintf("Linux Landlock ABI v%d is too old (ABI v%d / Linux %s or newer is required)", abi, minLandlockABI, minLandlockKernel)
	}
	return Support{
		Available:  false,
		Mechanism:  MechanismNone,
		Deprecated: false,
		Detail:     detail,
	}
}

// errNoGPU is returned for a policy that asks for the GPU on a machine
// without a supported one.
var errNoGPU = fmt.Errorf("%w: no supported GPU device on this machine (looked for the NVIDIA device nodes)", ErrUnavailable)

// gpuDeviceNodes returns the GPU device nodes present on this machine.
func gpuDeviceNodes() []string {
	var nodes []string
	for _, pattern := range gpuDevicePatterns {
		matches, _ := filepath.Glob(pattern)
		nodes = append(nodes, matches...)
	}
	return nodes
}

// DefaultLibPaths returns the default shared-library and fontconfig/font search
// directories for a confined worker on Linux.
func DefaultLibPaths() []string {
	return []string{
		"/lib",
		"/lib64",
		"/usr/lib",
		"/usr/lib64",
		"/usr/local/lib",
		"/etc/ld.so.cache",
		"/etc/fonts",
		"/usr/share/fonts",
		"/usr/local/share/fonts",
		"/var/cache/fontconfig",
	}
}

// DefaultExecPaths returns the default dynamic loader file paths on Linux.
// On Linux, execve of a dynamically linked ELF binary requires execute access
// on both the binary and its PT_INTERP dynamic loader. Only the literal loader
// files (not library directories) are listed, so a binary under /usr/lib
// cannot be started with execve. ExecPaths is not a boundary against a
// subverted worker, though: it can run any ELF file it may read by passing it
// to the loader as an argument (SECURITY.md section 1).
func DefaultExecPaths() []string {
	return []string{
		"/lib64/ld-linux-x86-64.so.2",
		"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
		"/usr/lib64/ld-linux-x86-64.so.2",
		"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
		"/lib/ld-linux-aarch64.so.1",
		"/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
		"/usr/lib/ld-linux-aarch64.so.1",
		"/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
		"/lib/ld-musl-x86_64.so.1",
		"/lib/ld-musl-aarch64.so.1",
	}
}

type ruleset struct {
	fd     int
	mask   uint64
	scoped uint64
	// pins holds a descriptor for each entry of the proc filesystem that
	// has a rule; see keepPins.
	pins []int
}

// procSuperMagic is the proc filesystem's type, and procRootIno the inode
// number of its root directory.
const (
	procSuperMagic = 0x9fa0
	procRootIno    = 1
)

func newRuleset(denyNet bool) (*ruleset, error) {
	abi := min(landlockABI(), len(fsMaskForABI)-1)
	if abi < minLandlockABI {
		return nil, ErrUnavailable
	}
	for {
		attr := rulesetAttr{handledAccessFS: fsMaskForABI[abi]}
		size := unsafe.Sizeof(attr.handledAccessFS)
		if abi >= netTCPMinABI {
			if denyNet {
				if abi >= netUDPMinABI {
					attr.handledAccessNet = accessNetAll
				} else {
					attr.handledAccessNet = accessNetTCP
				}
			}
			size += unsafe.Sizeof(attr.handledAccessNet)
		}
		if abi >= scopeMinABI {
			attr.scoped = scopeAll
			size += unsafe.Sizeof(attr.scoped)
		}
		fd, _, errno := syscall.Syscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr)), size, 0)
		if errno == 0 {
			return &ruleset{fd: int(fd), mask: attr.handledAccessFS, scoped: attr.scoped}, nil
		}
		if errno == syscall.EINVAL && abi > fallbackABI {
			abi = fallbackABI
			continue
		}
		return nil, fmt.Errorf("landlock create ruleset: %w", errno)
	}
}

func (r *ruleset) add(path string, access uint64) error {
	if path == "" {
		return nil
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	fd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("landlock open %s: %w", path, err)
	}
	pinned := false
	defer func() {
		if !pinned {
			_ = syscall.Close(fd)
		}
	}()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		access &= accessFileMask
	}
	attr := pathBeneathAttr{allowedAccess: access & r.mask, parentFD: int32(fd)}
	_, _, errno := syscall.Syscall6(sysLandlockAddRule, uintptr(r.fd), landlockRulePathBeneath, uintptr(unsafe.Pointer(&attr)), 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("landlock add %s: %w", path, errno)
	}
	// A rule is tied to the file it was made for, and the proc filesystem
	// makes a file anew each time the kernel has dropped it from its cache.
	// The descriptor keeps this one in the cache. The root of the
	// filesystem needs none: its mount keeps it.
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &fs); err == nil && fs.Type == procSuperMagic && st.Ino != procRootIno {
		r.pins = append(r.pins, fd)
		pinned = true
	}
	return nil
}

// keepPins leaves open, for the worker to inherit, the descriptor of each
// entry of the proc filesystem that has a rule. Without it the kernel is
// free to drop the entry from its cache, as it does when memory is short;
// the entry it makes next is another file, which the rule does not match,
// and the worker loses what its policy granted while it runs (seen on Linux
// 7.0.14 for /proc/cpuinfo and for a file under /proc/self, 2026-12-01).
// Nothing but the worker lives as long as the worker, so the worker holds
// them. Each only names its entry (O_PATH): it reads and writes nothing, and
// opening anything through it is decided by the same rules.
//
// They go above every descriptor the worker inherits, and never at 3, where
// a worker looks for its connection to the host. It must run before
// restrict, which may deny listing this process's descriptors.
func (r *ruleset) keepPins() error {
	if len(r.pins) == 0 {
		return nil
	}
	first := 4
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("ntconfine: list inherited descriptors: %w", err)
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd < first {
			continue
		}
		if flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); errno == 0 && flags&syscall.FD_CLOEXEC == 0 {
			first = fd + 1
		}
	}
	for i, pin := range r.pins {
		kept, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(pin), syscall.F_DUPFD, uintptr(first))
		if errno != 0 {
			return fmt.Errorf("ntconfine: keep the policy's %d entries of /proc open for the worker (Policy.MaxOpenFiles must leave room for them): %w", len(r.pins), errno)
		}
		_ = syscall.Close(pin)
		r.pins[i] = int(kept)
	}
	return nil
}

// addProxySocket grants connecting to the one Unix socket at path. Unlike
// add, a missing path is an error: a policy that names a proxy socket and
// then silently runs without it would look enforced and reach nothing.
func (r *ruleset) addProxySocket(path string) error {
	if r.mask&accessResolveUnix == 0 {
		return fmt.Errorf("%w: a proxy socket needs Landlock ABI %d (Linux %s)", ErrUnavailable, resolveUnixMinABI, resolveUnixMinKernel)
	}
	fd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("landlock open proxy socket %s: %w", path, err)
	}
	defer func() { _ = syscall.Close(fd) }()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
		return fmt.Errorf("ntconfine: proxy socket %s is not a socket", path)
	}
	attr := pathBeneathAttr{allowedAccess: accessProxySocket, parentFD: int32(fd)}
	_, _, errno := syscall.Syscall6(sysLandlockAddRule, uintptr(r.fd), landlockRulePathBeneath, uintptr(unsafe.Pointer(&attr)), 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("landlock add proxy socket %s: %w", path, errno)
	}
	return nil
}

func (r *ruleset) restrict() error {
	if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); errno != 0 {
		return fmt.Errorf("prctl NO_NEW_PRIVS: %w", errno)
	}
	if _, _, errno := syscall.AllThreadsSyscall(sysLandlockRestrictSelf, uintptr(r.fd), 0, 0); errno != 0 {
		return fmt.Errorf("landlock restrict: %w", errno)
	}
	_ = syscall.Close(r.fd)
	return nil
}

// maxInlinePipeSpecBytes is the StageSpec size that always fits the anonymous
// spec pipe before cmd.Start(). 4096 bytes matches Linux PIPE_BUF and the
// single-page minimum pipe capacity guaranteed even when pipe-user-pages-soft
// is exceeded. Larger specs first grow the pipe with F_SETPIPE_SZ so they can
// also be written synchronously, which avoids leaving a blocked goroutine and
// an open pipe behind when a Command(cfg) caller never starts the command.
const maxInlinePipeSpecBytes = 4096

// cgoLinked reports whether this program is linked with cgo, by asking the
// runtime for the facility the stage depends on: syscall.AllThreadsSyscall
// returns ENOTSUP in such a program without making the call. Having cgo
// enabled at build time is not enough to tell, since a program that links no
// cgo package is unaffected. Tests replace it.
var cgoLinked = sync.OnceValue(func() bool {
	_, _, errno := syscall.AllThreadsSyscall(syscall.SYS_GETPID, 0, 0, 0)
	return errno == syscall.ENOTSUP
})

// stageIsSelf reports whether stagePath is this program's own executable, as
// when a host re-executes itself as the stage.
func stageIsSelf(stagePath string) bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	a, errA := os.Stat(self)
	b, errB := os.Stat(stagePath)
	return errA == nil && errB == nil && os.SameFile(a, b)
}

// stageSelected returns the stage a host starts cfg's workers through: the
// file to run, resolved and checked by VerifyBinary. It refuses a policy under
// which the worker could change that file, or repoint a symbolic link on the
// way to it: the stage runs before any confinement, so whoever did either
// would control every later worker.
//
// The name is resolved once, here, and what it resolved to is both checked
// and returned. A caller runs the path it is given and does not resolve the
// name again: a link on the way can be repointed at any moment (an updater
// moving "current" to the next release), and a second look could find a
// stage that no check has seen, inside a write path. The name is checked
// besides, for the links it leads through as they are now.
//
// What is returned is a path, not an open file: a file put at that path
// before it is run is the one that runs. A worker cannot put one there under
// a policy this has passed; whoever else can write there can.
func stageSelected(cfg HelperConfig) (string, error) {
	named, err := stageNamed(cfg)
	if err != nil {
		return "", err
	}
	stage, err := VerifyBinary(named)
	if err != nil {
		return "", err
	}
	if err := cfg.Policy.CheckOutsideWritePaths(stage, named); err != nil {
		return "", err
	}
	return stage, nil
}

// stageNamed returns the stage as the host names it, unresolved: the path it
// configured, or the stage beside this program. That name may be a symbolic
// link, and the first of several.
func stageNamed(cfg HelperConfig) (string, error) {
	if cfg.StagePath != "" {
		return cfg.StagePath, nil
	}
	return siblingPath(DefaultStageBinary)
}

// helperCommand builds the command that starts workerPath through stagePath,
// the stage stageSelected chose for cfg.
func helperCommand(cfg HelperConfig, stagePath, workerPath string, ephemeral bool) (*exec.Cmd, func(), error) {
	// A host that re-executes itself as the stage can tell now that the stage
	// would refuse to run. Reporting it here names the cause; otherwise the
	// caller sees only its connection to the worker close.
	if stageIsSelf(stagePath) && cgoLinked() {
		return nil, nil, ErrCgoStage
	}
	pol := cfg.Policy
	if !slices.Contains(pol.ExecPaths, workerPath) {
		pol.ExecPaths = append(slices.Clone(pol.ExecPaths), workerPath)
	}
	specB64, err := EncodeStageSpec(StageSpec{
		Version:    SpecVersion,
		Policy:     pol,
		WorkerPath: workerPath,
		WorkerArgs: cfg.WorkerArgs,
	})
	if err != nil {
		return nil, nil, err
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	inline := len(specB64) <= maxInlinePipeSpecBytes
	if !inline {
		// Grow the pipe to hold the whole spec so the write below cannot block.
		// If the kernel refuses (per-user pipe page limits), fall back to a
		// background writer.
		sz, _, errno := syscall.Syscall(syscall.SYS_FCNTL, pw.Fd(), fSetPipeSz, uintptr(len(specB64)))
		inline = errno == 0 && int(sz) >= len(specB64)
	}
	if inline {
		if _, err := io.WriteString(pw, specB64); err != nil {
			_ = pw.Close()
			_ = pr.Close()
			return nil, nil, err
		}
		_ = pw.Close()
	} else {
		go func() {
			_, _ = io.WriteString(pw, specB64)
			_ = pw.Close()
		}()
	}

	// StartHelper (ephemeral == true) prepends the worker socket at ExtraFiles[0]
	// (child fd 3), followed by cfg.ExtraFiles, followed by pr. Command(cfg)
	// (ephemeral == false) puts cfg.ExtraFiles followed by pr.
	baseFD := 3 + len(cfg.ExtraFiles)
	if ephemeral {
		baseFD++
	}
	fdArg := fmt.Sprintf("fd:%d", baseFD)
	args := make([]string, 0, len(cfg.StageArgs)+2)
	args = append(args, cfg.StageArgs...)
	args = append(args, StageArg, fdArg)
	cmd := exec.Command(stagePath, args...)
	extra := make([]*os.File, 0, len(cfg.ExtraFiles)+1)
	extra = append(extra, cfg.ExtraFiles...)
	extra = append(extra, pr)
	cmd.ExtraFiles = extra
	return cmd, nil, nil
}

// RunStage parses the encoded stage specification from args (either via an
// inherited pipe descriptor "fd:<N>" or an inline base64 token), confines all OS
// threads of the current process with Landlock, rlimits, and seccomp-bpf, and
// replaces the process with the target worker binary. It returns only on failure.
func RunStage(args []string) error {
	var token string
	switch {
	case len(args) == 2 && args[0] == StageArg:
		token = args[1]
	case len(args) == 1 && strings.HasPrefix(args[0], StageArg+"="):
		token = strings.TrimPrefix(args[0], StageArg+"=")
	case len(args) == 1 && args[0] != "" && !strings.HasPrefix(args[0], "-"):
		token = args[0]
	default:
		return fmt.Errorf("ntconfine: usage: %s <spec>", StageArg)
	}
	marked := inStageNamespace()
	if token == stageProbeToken {
		if marked {
			return runStageProbe()
		}
		return runInNamespace(args, token, "", -1)
	}
	argToken := token
	fromFD, specFromFD, err := confine.ReadSpecFromFD(token)
	if specFromFD {
		if err != nil {
			return err
		}
		token = fromFD
	}
	spec, err := DecodeStageSpec(token)
	if err != nil {
		return err
	}
	// The mark comes from the environment, which whoever starts the stage
	// controls. It is believed only for a policy with AllowMetadata, the
	// one kind that has an inner stage: that stage then checks that it is
	// in a namespace made for it before it changes anything
	// (makeMountsReadOnly). For any other policy the mark changes nothing.
	inner := marked && spec.Policy.AllowMetadata
	if specFromFD && !inner {
		// The inner stage of a namespace inherits only what the outer one
		// kept, and the descriptors the outer one opens for it on purpose.
		if specFD, ok := specDescriptor(argToken); ok {
			if err := keepOnlyContractDescriptors(specFD); err != nil {
				return err
			}
		}
	}
	if spec.Policy.AllowMetadata && !inner {
		// Everything is checked again by the inner stage; checking here
		// too reports a bad policy before a process is spent on it.
		if err := spec.Policy.Validate(); err != nil {
			return err
		}
		if err := refuseWritableStage(spec.Policy); err != nil {
			return err
		}
		if cgoLinked() {
			return ErrCgoStage
		}
		// Who owns the worker binary can only be checked out here: in the
		// namespace every other owner looks the same. The check is made on
		// the open file, which the inner stage is given, so that it holds
		// for the file and not for whatever the path names a moment later.
		resolved, err := VerifyBinary(spec.WorkerPath)
		if err != nil {
			return err
		}
		workerFD, err := pinWorkerBinary(resolved)
		if err != nil {
			return err
		}
		err = runInNamespace(args, argToken, token, workerFD)
		_ = syscall.Close(workerFD)
		return err
	}
	if inner && spec.Policy.AllowMetadata {
		adoptPinnedWorker()
	}
	return runStagePolicy(spec.Policy, spec.WorkerPath, spec.WorkerArgs, inner)
}

// keepOnlyContractDescriptors marks every descriptor above specFD
// close-on-exec, so the worker inherits what the launch contract names
// (standard input, output and error, its connection, the host's
// ExtraFiles) and not a descriptor a host or one of its libraries left open
// without close-on-exec, such as a connection to an agent or a service.
// Marking rather than closing leaves this process's own descriptors alone;
// the Go runtime opens all of its own close-on-exec already.
func keepOnlyContractDescriptors(specFD int) error {
	if _, _, errno := syscall.Syscall(sysCloseRange, uintptr(specFD+1), uintptr(^uint32(0)), closeRangeCloexec); errno == 0 {
		return nil
	}
	// A container's own filter may refuse close_range. Do it one by one.
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("ntconfine: list inherited descriptors: %w", err)
	}
	for _, e := range entries {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd > specFD {
			syscall.CloseOnExec(fd)
		}
	}
	return nil
}

func setClampedRlimit(resource int, target uint64) error {
	var cur syscall.Rlimit
	if err := syscall.Getrlimit(resource, &cur); err != nil {
		return fmt.Errorf("getrlimit(%d): %w", resource, err)
	}
	if cur.Max != ^uint64(0) && target > cur.Max {
		target = cur.Max
	}
	next := syscall.Rlimit{Cur: target, Max: target}
	if err := syscall.Setrlimit(resource, &next); err != nil {
		return fmt.Errorf("setrlimit(%d, %d): %w", resource, target, err)
	}
	return nil
}

func applyResourceLimits(pol Policy) error {
	if err := setClampedRlimit(syscall.RLIMIT_CORE, 0); err != nil {
		return err
	}
	nofile := pol.MaxOpenFiles
	if nofile == 0 {
		nofile = defaultMaxOpenFiles
	}
	if err := setClampedRlimit(syscall.RLIMIT_NOFILE, nofile); err != nil {
		return err
	}
	as := pol.MaxAddressSpace
	if as == 0 {
		as = defaultMaxAddressSpace
	}
	if err := setClampedRlimit(syscall.RLIMIT_AS, as); err != nil {
		return err
	}
	nproc := pol.MaxProcesses
	if nproc == 0 {
		nproc = defaultMaxProcesses
	}
	if err := setClampedRlimit(rlimitNproc, nproc); err != nil {
		return err
	}
	return nil
}

// RunStagePolicy confines all OS threads of the current process according to pol
// and replaces the process with workerPath. It returns only on failure before
// Landlock restrict(); after restrict() succeeds, any failure exits the process.
//
// A policy that sets AllowMetadata needs the mount namespace that only
// RunStage sets up, and is refused here.
func RunStagePolicy(pol Policy, workerPath string, workerArgs []string) error {
	return runStagePolicy(pol, workerPath, workerArgs, false)
}

func runStagePolicy(pol Policy, workerPath string, workerArgs []string, inNamespace bool) error {
	if err := pol.Validate(); err != nil {
		return err
	}
	if pol.AllowMetadata && !inNamespace {
		return fmt.Errorf("%w: Policy.AllowMetadata needs the stage to be started through RunStage", ErrUnavailable)
	}
	// In the namespace the outer stage has checked this already.
	if !inNamespace {
		if err := refuseWritableStage(pol); err != nil {
			return err
		}
	}
	// Checked before anything is applied: in a cgo-linked stage the Landlock
	// and seccomp calls below cannot reach every thread and would fail with a
	// bare "operation not supported".
	if cgoLinked() {
		return ErrCgoStage
	}
	gpuNodes := gpuDeviceNodes()
	if pol.GPU && len(gpuNodes) == 0 {
		return errNoGPU
	}
	resolvedWorker, err := VerifyBinary(workerPath)
	releasePinnedWorker()
	if err != nil {
		return err
	}
	if pol.AllowMetadata {
		// Before anything else is applied, and before the capability this
		// needs is given up. From here on the filter may stop refusing the
		// metadata calls, because the kernel refuses them on every mount
		// but the writable ones.
		if err := makeMountsReadOnly(pol.WritePaths, pol.GPU); err != nil {
			return err
		}
		if err := confineInheritedDescriptors(); err != nil {
			return err
		}
		if err := dropCapabilities(true); err != nil {
			return err
		}
	}
	if err := applyResourceLimits(pol); err != nil {
		return err
	}
	r, err := newRuleset(true)
	if err != nil {
		return err
	}
	for _, p := range pol.ReadPaths {
		if err := r.add(p, accessReadPath); err != nil {
			return err
		}
	}
	for _, p := range pol.WritePaths {
		if err := r.add(p, accessWritePath); err != nil {
			return err
		}
	}
	execPaths := pol.ExecPaths
	if !slices.Contains(execPaths, resolvedWorker) {
		execPaths = append(slices.Clone(execPaths), resolvedWorker)
	}
	for _, p := range execPaths {
		if err := r.add(p, accessExecPath); err != nil {
			return err
		}
	}
	if err := r.add("/dev/null", accessDevNull); err != nil {
		return err
	}
	if pol.ProxySocket != "" {
		if err := r.addProxySocket(pol.ProxySocket); err != nil {
			return err
		}
	}
	// The filter below stops refusing kill only because Landlock's signal
	// scope keeps every signal inside this domain. Without the scope the
	// worker could signal any process of the user, so it does not start.
	if pol.AllowSignals && r.scoped&scopeSignal == 0 {
		return fmt.Errorf("%w: signals within the sandbox need Landlock ABI %d (Linux %s)", ErrUnavailable, scopeMinABI, scopeMinKernel)
	}
	if pol.GPU {
		for _, node := range gpuNodes {
			if err := r.add(node, accessGPUDevice); err != nil {
				return err
			}
		}
		for _, p := range gpuReadPaths {
			if err := r.add(p, accessReadPath); err != nil {
				return err
			}
		}
		for _, p := range gpuSelfWritePaths {
			if err := r.add(p, accessGPUSelfWrite); err != nil {
				return err
			}
		}
	}
	if err := r.keepPins(); err != nil {
		return err
	}
	// The worker gets no capability, whoever the host runs as: a host
	// running as root would otherwise hand all of its own to the worker
	// (setuid to any user, set the clock, reboot). After the rules above, so
	// that a root host's rules still name what it could open, and before
	// restrict sets no_new_privs, after which execve cannot give any back.
	if err := dropCapabilities(false); err != nil {
		return err
	}
	if err := r.restrict(); err != nil {
		return err
	}
	// Once restrict() succeeds, NO_NEW_PRIVS and the Landlock domain are
	// irreversible on all threads. Never return to an in-process caller in a
	// half-confined state without the seccomp filter.
	// socket(2) stays denied outright unless the policy names a proxy
	// socket, in which case only Unix stream sockets can be created and the
	// Landlock rule above decides which one can be reached.
	// The NVIDIA library opens its thread-name files with O_TRUNC and
	// creates a Unix sequenced-packet socket while starting, and fails if
	// either is refused, so a GPU policy loosens both.
	if err := denySyscalls(filterOptions{
		unixStream:    pol.ProxySocket != "",
		unixSeqpacket: pol.GPU,
		truncate:      pol.AllowTruncate || pol.GPU,
		signals:       pol.AllowSignals,
		metadata:      pol.AllowMetadata,
		signalScope:   r.scoped&scopeSignal != 0,
	}); err != nil {
		fmt.Fprintln(os.Stderr, "ntconfine:", err)
		os.Exit(1)
	}
	argv := make([]string, 0, 1+len(workerArgs))
	argv = append(argv, resolvedWorker)
	argv = append(argv, workerArgs...)
	if err := syscall.Exec(resolvedWorker, argv, []string{}); err != nil {
		fmt.Fprintln(os.Stderr, "ntconfine: exec:", err)
		os.Exit(1)
	}
	return nil
}

// openExitWatch needs no descriptor on Linux, where waitid(WNOWAIT) is a direct syscall.
func openExitWatch(pid int) (func() bool, error) {
	return func() bool { return waitForExitWithoutReap(pid) }, nil
}

// waitForExitWithoutReap blocks until child process pid has exited, leaving it
// as an unreaped zombie (WNOWAIT) so its PID and process group remain pinned
// while remaining group members are killed.
func waitForExitWithoutReap(pid int) bool {
	if pid <= 0 {
		return false
	}
	const pPID = 1
	var info [16]uint64 // 128-byte siginfo_t, 8-byte aligned
	for {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_WAITID,
			pPID,
			uintptr(pid),
			uintptr(unsafe.Pointer(&info[0])),
			uintptr(syscall.WEXITED|syscall.WNOWAIT),
			0,
			0,
		)
		if errno == syscall.EINTR {
			continue
		}
		return errno == 0
	}
}
