// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

package ntconfine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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

const sandboxExec = "/usr/bin/sandbox-exec"

var availableOnce = sync.OnceValue(func() bool { return applies(sandboxExec) })

// Available reports whether /usr/bin/sandbox-exec can apply a policy on this host.
// Inside an outer sandbox it cannot apply a nested policy, so it is probed once.
func Available() bool { return availableOnce() }

func applies(tool string) bool {
	return exec.Command(tool, "-p", "(version 1)(allow default)", "/usr/bin/true").Run() == nil
}

func socketpairCloexec() ([2]int, error) {
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	return fds, err
}

// Probe reports the macOS sandbox-exec capability of the current host.
//
// Note on macOS resource limits: unlike the Linux stage (which sets RLIMIT_AS,
// RLIMIT_NOFILE, RLIMIT_NPROC, and RLIMIT_CORE before execve), macOS
// /usr/bin/sandbox-exec does not set rlimits and setrlimit(RLIMIT_AS) is not
// enforced by the Darwin kernel; hosts rely on per-request context timeouts and
// explicit pixel/byte caps on macOS.
func Probe() Support {
	if Available() {
		return Support{
			Available:   true,
			Mechanism:   MechanismSandboxExec,
			ProxySocket: true,
			Signals:     true,
			GPU:         gpuPresent(),
			// pkg/confine marked this process restricted as it started.
			HostEnvironmentHidden: hostEnvironmentHidden(),
			Deprecated:            true,
			Detail:                "macOS /usr/bin/sandbox-exec (deprecated by Apple; denies network, mach-lookup, /dev/tty, /Users, /private/etc, and unlisted paths)",
		}
	}
	return Support{
		Available:  false,
		Mechanism:  MechanismNone,
		Deprecated: true,
		Detail:     "macOS /usr/bin/sandbox-exec is unavailable or nested inside an outer sandbox",
	}
}

// DefaultLibPaths returns the default library and font search directories for a
// confined worker on macOS. Both Apple Silicon (/opt/homebrew) and Intel (/usr/local)
// are narrowed to lib, Cellar, and opt so service data (/opt/homebrew/var) and
// configuration files (/opt/homebrew/etc) remain unreadable.
func DefaultLibPaths() []string {
	return []string{
		"/opt/homebrew/lib",
		"/opt/homebrew/Cellar",
		"/opt/homebrew/opt",
		"/usr/local/lib",
		"/usr/local/Cellar",
		"/usr/local/opt",
		"/usr/lib",
		"/System/Library",
		"/Library/Fonts",
	}
}

// DefaultExecPaths returns the default system loader executables on macOS.
// dyld is covered by system.sb, so none are required beyond the worker binary.
func DefaultExecPaths() []string { return nil }

// q writes s as a string of the profile language, in which only a backslash
// and a double quote need an escape; every other byte stands for itself.
// strconv.Quote does not do: it writes a character Go does not count as
// printable (an ideographic space, a no-break space, the joiner in an emoji
// name) as \uXXXX, which the profile language does not read, so the rule
// named another path and granted nothing.
func q(s string) string { return `"` + sbplEscaper.Replace(s) + `"` }

var sbplEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

func sbplPathFilter(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	if st, err := os.Stat(p); err == nil && st.IsDir() {
		return fmt.Sprintf("(subpath %s)", q(p))
	}
	return fmt.Sprintf("(literal %s)", q(p))
}

func appendAncestorLiterals(dst []string, path string) []string {
	if path == "" {
		return dst
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	dir := filepath.Dir(filepath.Clean(path))
	for {
		lit := fmt.Sprintf("(literal %s)", q(dir))
		if !slices.Contains(dst, lit) {
			dst = append(dst, lit)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return dst
}

// HelperPolicy renders the macOS sandbox-exec SBPL profile for pol.
func HelperPolicy(pol Policy) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	w("(version 1)")
	w("(deny default)")
	w("(import \"dyld-support.sb\")")
	w("(allow syscall*)")
	w("(allow system-mac-syscall)")
	w("(allow mach-bootstrap)")
	w("(deny mach-lookup)")
	w("(deny mach-register)")
	w("(deny ipc-posix-shm*)")
	w("(deny file-write* (subpath \"/cores\"))")
	w("(deny file-read* file-test-existence (subpath \"/private/etc\") (subpath \"/etc\") (subpath \"/Users\") (subpath \"/private/var/root\"))")

	var execLiterals []string
	metaLiterals := []string{
		"(literal \"/tmp\")",
		"(literal \"/var\")",
		"(literal \"/private\")",
	}
	for _, exe := range pol.ExecPaths {
		if exe == "" {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		lit := fmt.Sprintf("(literal %s)", q(exe))
		if !slices.Contains(execLiterals, lit) {
			execLiterals = append(execLiterals, lit)
		}
		metaLiterals = appendAncestorLiterals(metaLiterals, exe)
	}
	if len(execLiterals) > 0 {
		w("(allow process-exec %s)", strings.Join(execLiterals, " "))
	}

	// Policy.AllowSignals changes nothing here: this profile does not let a
	// worker start another process, so itself is all there is to signal.
	w("(allow signal (target self))")
	// The C library and the Go runtime read sysctls at start-up, and Apple's
	// own system.sb allows them all; a process cannot start without them.
	// What is taken back: the tables of every process on the machine, and
	// any information about a process other than the worker itself.
	// (kern.procargs2 cannot be taken back this way; SECURITY.md section 4.)
	w("(allow sysctl-read)")
	w("(deny sysctl-read (sysctl-name-prefix \"kern.proc.\"))")
	w("(deny process-info*)")
	w("(allow process-info* (target self))")

	readFilters := slices.Clone(execLiterals)
	for _, rp := range pol.ReadPaths {
		if rp == "" {
			continue
		}
		f := sbplPathFilter(rp)
		if !slices.Contains(readFilters, f) {
			readFilters = append(readFilters, f)
		}
		metaLiterals = appendAncestorLiterals(metaLiterals, rp)
	}
	if len(readFilters) > 0 {
		w("(allow file-read* file-test-existence file-map-executable %s)", strings.Join(readFilters, " "))
	}

	var writeFilters []string
	for _, wp := range pol.WritePaths {
		if wp == "" {
			continue
		}
		f := sbplPathFilter(wp)
		if !slices.Contains(writeFilters, f) {
			writeFilters = append(writeFilters, f)
		}
		metaLiterals = appendAncestorLiterals(metaLiterals, wp)
	}
	if len(writeFilters) > 0 {
		w("(allow file-read* file-write* file-test-existence %s)", strings.Join(writeFilters, " "))
	}
	if len(metaLiterals) > 0 {
		w("(allow file-read-metadata file-test-existence %s)", strings.Join(metaLiterals, " "))
	}

	w("(allow file-read* file-write* file-test-existence (literal \"/dev/null\"))")
	w("(allow file-read* file-test-existence (literal \"/dev/urandom\") (literal \"/dev/random\"))")
	// Explicit denies last, so they hold even if a caller lists /dev or a
	// parent directory in ReadPaths or WritePaths.
	w("(deny file-read* file-write* (literal \"/dev/tty\"))")
	// Nor may a worker write where profiles like this one are kept, which is
	// under the temporary directory a policy may well make writable. A worker
	// that could would replace the profile the next one starts under.
	w("(deny file-write* (regex #\"%s\"))", profileDirPattern)
	w("(deny network*)")
	if pol.ProxySocket != "" {
		// The one exception to the line above, and it must come after it:
		// connecting out to this single Unix socket. Nothing else about the
		// network opens up: no other Unix socket, no TCP or UDP, no binding
		// or listening. The profile matches the socket's real path, so the
		// directory is resolved; the socket itself is never followed.
		w("(allow network-outbound (remote unix-socket (path-literal %s)))", q(resolveProxySocket(pol.ProxySocket)))
	}
	if pol.GPU {
		// The GPU, and nothing around it. These two rules were found by
		// removing everything else until Metal stopped working: the GPU
		// device's user client, and the service that compiles shader source
		// (which a worker needs only if it compiles shaders at run time).
		// They follow (deny mach-lookup) above, which they must.
		w("(allow iokit-open (iokit-user-client-class %s))", q(gpuUserClientClass))
		w("(allow mach-lookup (global-name %s))", q(gpuShaderCompilerService))
	}
	if pol.Camera {
		w("(allow device-camera)")
		// CoreMediaIO registers for power changes while discovering devices.
		// Its video sample buffers are shared IOSurfaces.
		w("(allow iokit-open-user-client (iokit-user-client-class %s))", q("RootDomainUserClient"))
		w("(allow iokit-open-user-client (iokit-user-client-class %s))", q("IOSurfaceRootUserClient"))
		for _, service := range cameraServices {
			w("(allow mach-lookup (global-name %s))", q(service))
		}
	}
	if pol.Speaker {
		// Playing, and nothing around it: the sound server, the service that
		// lists audio components, and the component Core Audio loads into the
		// process. They follow (deny mach-lookup) above, which they must.
		// Without any one of them Core Audio finds no device, or crashes.
		for _, service := range speakerServices {
			w("(allow mach-lookup (global-name %s))", q(service))
		}
		w("(allow file-read* file-test-existence file-map-executable (subpath %s))", q(speakerComponent))
	}
	return b.String()
}

// Camera discovery and capture services from the system App Sandbox camera
// profile, plus the privacy services responsible for checking authorization.
var cameraServices = [...]string{
	"com.apple.tccd", "com.apple.tccd.system",
	"com.apple.applecamerad", "com.apple.appleh13camerad",
	"com.apple.cmio.registerassistantservice",
	"com.apple.cmio.registerassistantservice.system-extensions",
}

// What a worker needs to play sound through Core Audio. The sound server also
// serves microphones; macOS asks it who may record, and a worker with these
// rules may not.
var speakerServices = [...]string{
	"com.apple.audio.audiohald",
	"com.apple.audio.AudioComponentRegistrar",
}

const speakerComponent = "/System/Library/Components/CoreAudio.component"

// What a worker needs for GPU computation on Apple silicon. Verified on
// macOS 27 by TestDarwinGPU: with either rule removed, Metal cannot create a
// device or cannot compile a shader.
const (
	gpuUserClientClass       = "AGXDeviceUserClient"
	gpuShaderCompilerService = "com.apple.MTLCompilerService"
)

// gpuPresent reports whether this machine has the GPU those rules name. A
// test replaces it.
var gpuPresent = func() bool { return appleGPU(sysctlFlag) }

// appleGPU reports whether the machine has Apple's own GPU, given a reader
// of boolean sysctls: it has on Apple silicon hardware. An Intel Mac has
// other device classes. So has a virtual machine on Apple silicon, whose
// GPU is a paravirtual one; rules for it have not been worked out. On
// either the rules above would grant nothing, so the GPU is reported as
// absent and a policy that asks for it is refused, as on Linux without a
// supported driver.
func appleGPU(flag func(name string) bool) bool {
	return flag("hw.optional.arm64") && !flag("kern.hv_vmm_present")
}

// sysctlFlag reports whether the named sysctl exists and is not zero.
func sysctlFlag(name string) bool {
	v, err := syscall.SysctlUint32(name)
	return err == nil && v != 0
}

// errNoGPU is returned for a policy that asks for the GPU on a machine
// without it.
var errNoGPU = fmt.Errorf("%w: no supported GPU on this machine (the GPU of Apple silicon hardware; not an Intel Mac or a virtual machine)", ErrUnavailable)

func ownerCheckedOutsideNamespace(os.FileInfo) bool { return false }

// MetadataAvailable reports whether a worker can be given
// Policy.AllowMetadata. On macOS that needs nothing: the profile already
// confines changes of mode, times and attributes to WritePaths.
func MetadataAvailable(HelperConfig) error {
	if !Available() {
		return ErrUnavailable
	}
	return nil
}

const (
	darwinMaxPathLen    = 1024
	darwinCaseSensitive = 11 // _PC_CASE_SENSITIVE from <unistd.h>
)

// canonicalExistingPath resolves symlinks and on-disk APFS casing for an
// existing path, as the kernel names it. A directory or a regular file is
// opened and asked for its path. Anything else (a socket, a named pipe, a
// device) is not opened: its directory is asked, and its own name kept.
func canonicalExistingPath(path string) (string, bool) {
	if canon, ok := openedPath(path); ok {
		return canon, true
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", false
	}
	if dir, ok := openedPath(filepath.Dir(resolved)); ok {
		return filepath.Join(dir, filepath.Base(resolved)), true
	}
	return resolved, true
}

// openedPath opens the directory or regular file at path and returns the
// path the kernel gives for it (F_GETPATH). It opens nothing else: opening
// a named pipe to read waits until someone writes to it and counts as its
// reader meanwhile, and opening a device can act on the device. O_NONBLOCK
// keeps the open from waiting should the file be swapped for one of those
// after it was examined.
func openedPath(path string) (string, bool) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return "", false
	}
	if kind := st.Mode & syscall.S_IFMT; kind != syscall.S_IFDIR && kind != syscall.S_IFREG {
		return "", false
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", false
	}
	var buf [darwinMaxPathLen]byte
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETPATH, uintptr(unsafe.Pointer(&buf[0])))
	_ = syscall.Close(fd)
	if errno != 0 {
		return "", false
	}
	if n := strings.IndexByte(string(buf[:]), 0); n > 0 {
		return string(buf[:n]), true
	}
	return "", false
}

// resolveDarwinPath resolves the deepest existing prefix of path (symlinks
// and on-disk casing), returning the reassembled path and the resolved
// existing directory so callers can query its filesystem attributes.
func resolveDarwinPath(path string) (resolved, existingDir string) {
	path = filepath.Clean(path)
	dir, rest := filepath.Dir(path), filepath.Base(path)
	for {
		if canon, ok := canonicalExistingPath(dir); ok {
			return filepath.Join(canon, rest), canon
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return path, "/"
		}
		dir, rest = parent, filepath.Join(filepath.Base(dir), rest)
	}
}

// resolveProxySocket returns path with the symlinks and on-disk casing in its
// directory resolved (on macOS /tmp and /var are symlinks into /private),
// leaving the final element as given. Where part of the directory does not
// exist yet, the part that does is resolved and the rest kept as written.
func resolveProxySocket(path string) string {
	resolved, _ := resolveDarwinPath(path)
	return resolved
}

// proxySocketOutsideWritePaths refuses a policy whose proxy socket lies in a
// writable path once both are resolved as the profile resolves them, taking
// case-insensitive APFS volumes into account. Policy.Validate compares the
// paths as written, which a symlink or mismatched case defeats (/tmp/x and
// /private/tmp/X name one directory on default APFS). The profile allows the
// connection by path, so a worker that can write there can rename another
// socket onto the name and connect to that instead.
func proxySocketOutsideWritePaths(pol Policy) error {
	if pol.ProxySocket == "" {
		return nil
	}
	socket, socketBase := resolveDarwinPath(pol.ProxySocket)
	socketCaseFold := false
	if cs, err := syscall.Pathconf(socketBase, darwinCaseSensitive); err == nil && cs == 0 {
		socketCaseFold = true
	}
	for _, w := range pol.WritePaths {
		if w == "" {
			continue
		}
		var resolved, writeBase string
		if canon, ok := canonicalExistingPath(w); ok {
			resolved, writeBase = canon, canon
		} else {
			resolved, writeBase = resolveDarwinPath(w)
		}
		caseFold := socketCaseFold
		if !caseFold {
			if cs, err := syscall.Pathconf(writeBase, darwinCaseSensitive); err == nil && cs == 0 {
				caseFold = true
			}
		}
		prefix := strings.TrimSuffix(resolved, "/") + "/"
		inside := socket == resolved || strings.HasPrefix(socket, prefix)
		if !inside && caseFold {
			inside = strings.EqualFold(socket, resolved) ||
				(len(socket) >= len(prefix) && strings.EqualFold(socket[:len(prefix)], prefix))
		}
		if inside {
			return fmt.Errorf("ntconfine: proxy socket %q is inside the writable path %q (both resolve under %q)", pol.ProxySocket, w, resolved)
		}
	}
	return nil
}

// profileDirPattern matches every directory this package keeps profiles in,
// wherever the temporary directory is, and everything inside one. Every
// profile denies writing to what it matches, so each profile file must be
// created inside such a directory: userProfileDir or fallbackProfileDir.
const profileDirPattern = `/ntconfine-sbpl-[^/]+(/|$)`

// userProfileDir returns the directory under the temporary directory in
// which every host and stage of this user keeps its profiles, making it if
// need be. It is used only if it is a directory of this user's that no one
// else can enter: in a temporary directory shared with other users, someone
// else may have made that name first.
func userProfileDir() (string, bool) {
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("ntconfine-sbpl-%d", os.Geteuid()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", false
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		return "", false
	}
	if raw, ok := st.Sys().(*syscall.Stat_t); !ok || int(raw.Uid) != os.Geteuid() {
		return "", false
	}
	return dir, true
}

// fallbackProfileDir is a directory of this process's own, made when the
// user's cannot be used. Nothing removes it.
var fallbackProfileDir = sync.OnceValues(func() (string, error) {
	return os.MkdirTemp("", "ntconfine-sbpl-*")
})

// cachedProfile returns a file in dir, named after sbpl, that holds sbpl. A
// file already there is used only if it holds exactly that.
func cachedProfile(dir, sbpl string) (string, error) {
	sum := sha256.Sum256([]byte(sbpl))
	name := filepath.Join(dir, hex.EncodeToString(sum[:16])+".sb")
	if have, err := os.ReadFile(name); err == nil && string(have) == sbpl {
		return name, nil
	}
	f, err := os.CreateTemp(dir, "sbpl-*.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	_, werr := f.WriteString(sbpl)
	cerr := f.Close()
	if err := errors.Join(werr, cerr); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, name); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return name, nil
}

// writeProfileFile writes sbpl to a file in a profile directory and returns
// its path and a function that removes it. An ephemeral profile is a file of
// its own, for one worker. Any other is named after its contents, shared
// with every worker under the same policy and left in place.
func writeProfileFile(sbpl string, ephemeral bool) (string, func(), error) {
	if dir, ok := userProfileDir(); ok {
		if name, cleanup, err := writeProfileIn(dir, sbpl, ephemeral); err == nil {
			return name, cleanup, nil
		}
	}
	dir, err := fallbackProfileDir()
	if err != nil {
		return "", nil, err
	}
	return writeProfileIn(dir, sbpl, ephemeral)
}

func writeProfileIn(dir, sbpl string, ephemeral bool) (string, func(), error) {
	if !ephemeral {
		name, err := cachedProfile(dir, sbpl)
		if err != nil {
			return "", nil, err
		}
		return name, func() {}, nil
	}
	f, err := os.CreateTemp(dir, "worker-*.sb")
	if err != nil {
		return "", nil, err
	}
	name := f.Name()
	_, werr := f.WriteString(sbpl)
	cerr := f.Close()
	if err := errors.Join(werr, cerr); err != nil {
		_ = os.Remove(name)
		return "", nil, err
	}
	return name, func() { _ = os.Remove(name) }, nil
}

// probeMetadata is MetadataAvailable: nothing is run to find out on macOS.
func probeMetadata(cfg HelperConfig, _ string) error { return MetadataAvailable(cfg) }

// stageSelected has nothing to choose or check: StartHelper and Command start
// sandbox-exec themselves on macOS, with no stage between.
func stageSelected(HelperConfig) (string, error) { return "", nil }

func helperCommand(cfg HelperConfig, _, workerPath string, ephemeral bool) (*exec.Cmd, func(), error) {
	pol := cfg.Policy
	if !slices.Contains(pol.ExecPaths, workerPath) {
		pol.ExecPaths = append(slices.Clone(pol.ExecPaths), workerPath)
	}
	if err := proxySocketOutsideWritePaths(pol); err != nil {
		return nil, nil, err
	}
	profilePath, cleanup, err := writeProfileFile(HelperPolicy(pol), ephemeral)
	if err != nil {
		return nil, nil, err
	}
	args := make([]string, 0, 3+len(cfg.WorkerArgs))
	args = append(args, "-f", profilePath, workerPath)
	args = append(args, cfg.WorkerArgs...)
	cmd := exec.Command(sandboxExec, args...)
	if len(cfg.ExtraFiles) > 0 {
		cmd.ExtraFiles = slices.Clone(cfg.ExtraFiles)
	}
	return cmd, cleanup, nil
}

// RunStage parses the encoded stage specification from args (either via an
// inherited pipe descriptor "fd:<N>" or an inline base64 token) and replaces
// the current process with /usr/bin/sandbox-exec enforcing the policy on
// WorkerPath (enabling cross-language hosts such as Rust to invoke
// ntconfine-stage identically on macOS and Linux). It returns only on failure.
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
	argToken := token
	if fromFD, ok, err := confine.ReadSpecFromFD(token); ok {
		if err != nil {
			return err
		}
		token = fromFD
		if specFD, ok := specDescriptor(argToken); ok {
			if err := keepOnlyContractDescriptors(specFD); err != nil {
				return err
			}
		}
	}
	spec, err := DecodeStageSpec(token)
	if err != nil {
		return err
	}
	return RunStagePolicy(spec.Policy, spec.WorkerPath, spec.WorkerArgs)
}

// keepOnlyContractDescriptors marks every descriptor above specFD
// close-on-exec, so the worker inherits what the launch contract names and
// not a descriptor its host left open without close-on-exec. See the Linux
// version.
func keepOnlyContractDescriptors(specFD int) error {
	entries, err := os.ReadDir("/dev/fd")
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

func stageProfilePath(sbpl string) (string, error) {
	profilePath, _, err := writeProfileFile(sbpl, false)
	return profilePath, err
}

// RunStagePolicy validates pol and workerPath and replaces the current process
// with /usr/bin/sandbox-exec enforcing pol via a 0600 "-f" SBPL profile file
// (so policy paths never appear in argv / ps).
func RunStagePolicy(pol Policy, workerPath string, workerArgs []string) error {
	if err := pol.Validate(); err != nil {
		return err
	}
	if err := refuseWritableStage(pol); err != nil {
		return err
	}
	if pol.GPU && Available() && !gpuPresent() {
		return errNoGPU
	}
	resolvedWorker, err := VerifyBinary(workerPath)
	if err != nil {
		return err
	}
	if !Available() {
		if !pol.AllowUnsandboxed {
			return ErrUnavailable
		}
		argv := make([]string, 0, 1+len(workerArgs))
		argv = append(argv, resolvedWorker)
		argv = append(argv, workerArgs...)
		return syscall.Exec(resolvedWorker, argv, []string{})
	}
	if !slices.Contains(pol.ExecPaths, resolvedWorker) {
		pol.ExecPaths = append(slices.Clone(pol.ExecPaths), resolvedWorker)
	}
	if err := proxySocketOutsideWritePaths(pol); err != nil {
		return err
	}
	profilePath, err := stageProfilePath(HelperPolicy(pol))
	if err != nil {
		return err
	}
	argv := make([]string, 0, 4+len(workerArgs))
	argv = append(argv, sandboxExec, "-f", profilePath, resolvedWorker)
	argv = append(argv, workerArgs...)
	return syscall.Exec(sandboxExec, argv, []string{})
}

// openExitWatch attaches a kqueue EVFILT_PROC NOTE_EXIT watcher to pid at
// launch time so reaping never depends on a free descriptor being available
// later. Unlike Darwin's waitid(2), which can return when a child is stopped
// even with WEXITED, EVFILT_PROC with NOTE_EXIT wakes only on termination (or
// reports ESRCH if pid is already an unreaped zombie).
func openExitWatch(pid int) (func() bool, error) {
	if pid <= 0 {
		return nil, nil
	}
	syscall.ForkLock.RLock()
	kq, err := syscall.Kqueue()
	if err == nil {
		syscall.CloseOnExec(kq)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, err
	}

	ev := syscall.Kevent_t{
		Ident:  uint64(pid),
		Filter: syscall.EVFILT_PROC,
		Flags:  syscall.EV_ADD | syscall.EV_ONESHOT,
		Fflags: syscall.NOTE_EXIT,
	}
	var out [1]syscall.Kevent_t
	var zero syscall.Timespec
	n, err := syscall.Kevent(kq, []syscall.Kevent_t{ev}, out[:], &zero)
	if err != nil {
		_ = syscall.Close(kq)
		if errors.Is(err, syscall.ESRCH) {
			return func() bool { return true }, nil
		}
		return nil, err
	}
	if n > 0 {
		_ = syscall.Close(kq)
		if out[0].Flags&syscall.EV_ERROR != 0 {
			if syscall.Errno(out[0].Data) == syscall.ESRCH {
				return func() bool { return true }, nil
			}
			return nil, syscall.Errno(out[0].Data)
		}
		return func() bool { return true }, nil
	}

	var once sync.Once
	var ok bool
	return func() bool {
		once.Do(func() {
			defer func() { _ = syscall.Close(kq) }()
			var events [1]syscall.Kevent_t
			for {
				m, kerr := syscall.Kevent(kq, nil, events[:], nil)
				if errors.Is(kerr, syscall.EINTR) {
					continue
				}
				if kerr != nil {
					ok = false
					return
				}
				if m > 0 {
					ok = events[0].Flags&syscall.EV_ERROR == 0 || syscall.Errno(events[0].Data) == syscall.ESRCH
					return
				}
			}
		})
		return ok
	}, nil
}

// waitForExitWithoutReap blocks until child process pid has exited without
// reaping it, used when a Helper was constructed without openExitWatch.
func waitForExitWithoutReap(pid int) bool {
	wait, err := openExitWatch(pid)
	if err != nil || wait == nil {
		return false
	}
	return wait()
}
