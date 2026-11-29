// Copyright (c) 2026 Neomantra Corp. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-NimbleTerminal-Linking-Exception OR LicenseRef-Neomantra-Commercial

//go:build darwin

package ntconfine

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// gpuProbeSource is a program that uses the GPU the way a model runtime
// does: it creates the Metal device, compiles a compute shader from source,
// and runs it. It then tries things a GPU worker has no business doing and
// reports whether each was refused.
const gpuProbeSource = `#import <Metal/Metal.h>
#import <Foundation/Foundation.h>
#include <servers/bootstrap.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>

static NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
  "kernel void dbl(device float *d [[buffer(0)]], uint i [[thread_position_in_grid]]) { d[i] = d[i] * 2.0; }\n";

static void others(const char *tcp_port) {
  mach_port_t p = MACH_PORT_NULL;
  printf("mach_cfprefsd=%s\n", bootstrap_look_up(bootstrap_port, "com.apple.cfprefsd.agent", &p) == KERN_SUCCESS ? "REACHED" : "refused");
  printf("mach_windowserver=%s\n", bootstrap_look_up(bootstrap_port, "com.apple.windowserver.active", &p) == KERN_SUCCESS ? "REACHED" : "refused");
  int fd = open("/etc/passwd", O_RDONLY);
  printf("read_etc=%s\n", fd >= 0 ? "REACHED" : "refused");
  int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a; memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET; a.sin_port = htons(atoi(tcp_port)); inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
  printf("tcp=%s\n", (s >= 0 && connect(s, (struct sockaddr *)&a, sizeof(a)) == 0) ? "REACHED" : "refused");
}

int main(int argc, char **argv) {
  @autoreleasepool {
    setvbuf(stdout, NULL, _IONBF, 0);
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    printf("device=%s\n", dev ? "ok" : "none");
    if (dev) {
      id<MTLCommandQueue> q = [dev newCommandQueue];
      id<MTLBuffer> buf = [dev newBufferWithLength:16 * sizeof(float) options:MTLResourceStorageModeShared];
      float *v = buf.contents;
      for (int i = 0; i < 16; i++) v[i] = i;
      NSError *err = nil;
      id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
      printf("compile=%s\n", lib ? "ok" : "failed");
      if (lib) {
        id<MTLComputePipelineState> ps = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"dbl"] error:&err];
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:ps];
        [enc setBuffer:buf offset:0 atIndex:0];
        [enc dispatchThreads:MTLSizeMake(16, 1, 1) threadsPerThreadgroup:MTLSizeMake(16, 1, 1)];
        [enc endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        printf("compute=%s\n", (cb.status == MTLCommandBufferStatusCompleted && v[5] == 10.0f && v[15] == 30.0f) ? "ok" : "failed");
      }
    }
    others(argc > 1 ? argv[1] : "1");
  }
  return 0;
}
`

func buildGPUProbe(t *testing.T) (bin, dir string) {
	t.Helper()
	if _, err := os.Stat("/usr/bin/cc"); err != nil {
		t.Skip("no C compiler to build the GPU probe")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "gpu_probe.m")
	bin = filepath.Join(dir, "gpu_probe")
	if err := os.WriteFile(src, []byte(gpuProbeSource), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/usr/bin/cc", "-fobjc-arc", "-framework", "Metal", "-framework", "Foundation", "-o", bin, src).CombinedOutput(); err != nil {
		t.Skipf("cannot build the GPU probe: %v\n%s", err, out)
	}
	return bin, dir
}

func parseProbe(out []byte) map[string]string {
	got := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			got[k] = v
		}
	}
	return got
}

func TestDarwinGPUProfile(t *testing.T) {
	closed := HelperPolicy(DefaultPolicy("/usr/bin/true"))
	if strings.Contains(closed, "iokit") || strings.Contains(closed, "MTLCompilerService") {
		t.Fatalf("a policy without the GPU mentions it:\n%s", closed)
	}
	pol := DefaultPolicy("/usr/bin/true")
	pol.GPU = true
	open := HelperPolicy(pol)
	added := strings.TrimPrefix(open, closed)
	want := "(allow iokit-open (iokit-user-client-class \"AGXDeviceUserClient\"))\n" +
		"(allow mach-lookup (global-name \"com.apple.MTLCompilerService\"))\n"
	if added != want {
		t.Errorf("the GPU adds:\n%swant exactly:\n%s", added, want)
	}
	// The grants must follow the blanket denial of Mach lookups to take effect.
	if strings.Index(open, "MTLCompilerService") < strings.Index(open, "(deny mach-lookup)") {
		t.Error("the shader compiler rule comes before (deny mach-lookup)")
	}
}

// A worker given the GPU can compute on it, and gains nothing else.
func TestDarwinGPU(t *testing.T) {
	if !Available() {
		t.Skip("sandbox-exec unavailable")
	}
	if !Probe().GPU {
		t.Skip("this machine does not have the GPU the profile's rules name")
	}
	bin, dir := buildGPUProbe(t)
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcp.Close() }()
	_, port, _ := net.SplitHostPort(tcp.Addr().String())

	// Unconfined, the probe must work, or the machine has no usable GPU and
	// the rest would prove nothing.
	out, err := exec.Command(bin, port).Output()
	if base := parseProbe(out); err != nil || base["compute"] != "ok" {
		t.Skipf("no usable Metal device on this machine: %v %v", base, err)
	}

	run := func(pol Policy, workDir string) map[string]string {
		t.Helper()
		cmd, _, err := Command(HelperConfig{Policy: pol, WorkerPath: bin, WorkerArgs: []string{port}, Dir: workDir})
		if err != nil {
			t.Fatalf("Command: %v", err)
		}
		out, _ := cmd.Output()
		return parseProbe(out)
	}

	closed := run(DefaultPolicy(bin, dir), dir)
	if closed["device"] != "none" {
		t.Errorf("without the GPU in its policy the worker got a device: %v", closed)
	}

	pol := DefaultPolicy(bin, dir)
	pol.GPU = true
	got := run(pol, dir)
	if got["device"] != "ok" || got["compile"] != "ok" || got["compute"] != "ok" {
		t.Errorf("with the GPU granted, the worker could not compute on it: %v", got)
	}
	// Everything else is as closed as before.
	for _, name := range []string{"mach_cfprefsd", "mach_windowserver", "read_etc", "tcp"} {
		if got[name] != "refused" {
			t.Errorf("with the GPU granted, %s = %q, want refused", name, got[name])
		}
		if closed[name] != "refused" {
			t.Errorf("without the GPU, %s = %q, want refused", name, closed[name])
		}
	}
}

func TestDarwinGPUNeedsAWorkingDirectory(t *testing.T) {
	// Whatever this machine has: a GPU policy is refused sooner without one.
	defer func(f func() bool) { gpuPresent = f }(gpuPresent)
	gpuPresent = func() bool { return true }
	pol := DefaultPolicy("/usr/bin/true")
	pol.GPU = true
	if _, _, err := Command(HelperConfig{Policy: pol, WorkerPath: "/usr/bin/true"}); err == nil || !strings.Contains(err.Error(), "Dir") {
		t.Errorf("a GPU policy with no working directory: err = %v", err)
	}
	if _, _, err := Command(HelperConfig{Policy: pol, WorkerPath: "/usr/bin/true", Dir: "relative/dir"}); err == nil {
		t.Error("a relative working directory was accepted")
	}
	noGPU := DefaultPolicy("/usr/bin/true")
	noGPU.AllowUnsandboxed = !Available()
	if _, _, err := Command(HelperConfig{Policy: noGPU, WorkerPath: "/usr/bin/true"}); err != nil {
		t.Errorf("a policy without the GPU needs no working directory: %v", err)
	}
}

// The profile's GPU rules name the device of Apple's own GPU. An Intel Mac
// has other devices, and so has a virtual machine on Apple silicon, so there
// the rules grant nothing. Probe must not report a GPU it cannot grant.
func TestDarwinGPUIsReportedOnlyWhereTheRulesNameADevice(t *testing.T) {
	for _, c := range []struct {
		name                 string
		appleSilicon, inside bool
		want                 bool
	}{
		{"Apple silicon hardware", true, false, true},
		{"an Intel Mac", false, false, false},
		{"a virtual machine on Apple silicon", true, true, false},
		{"a virtual machine on an Intel Mac", false, true, false},
	} {
		flag := func(name string) bool {
			switch name {
			case "hw.optional.arm64":
				return c.appleSilicon
			case "kern.hv_vmm_present":
				return c.inside
			}
			t.Errorf("%s: asked for %q", c.name, name)
			return false
		}
		if got := appleGPU(flag); got != c.want {
			t.Errorf("%s: appleGPU = %v, want %v", c.name, got, c.want)
		}
	}
	if sup := Probe(); sup.Available && sup.GPU != appleGPU(sysctlFlag) {
		t.Errorf("Probe reports GPU = %v; this machine's own answer is %v", sup.GPU, appleGPU(sysctlFlag))
	}
}

// Where the GPU cannot be granted, Probe says so and a policy that asks for
// it is refused, by the client and by the stage, as on Linux without a
// supported driver. Before, the worker started and found no device.
func TestDarwinWithoutItsGPUAPolicyThatAsksForItIsRefused(t *testing.T) {
	if !Available() {
		t.Skip("sandbox-exec unavailable")
	}
	defer func(f func() bool) { gpuPresent = f }(gpuPresent)
	gpuPresent = func() bool { return false }
	if Probe().GPU {
		t.Error("Probe reports a GPU on a machine without the one the rules name")
	}
	dir := t.TempDir()
	pol := DefaultPolicy("/usr/bin/true", dir)
	pol.GPU = true
	if _, _, err := Command(HelperConfig{Policy: pol, WorkerPath: "/usr/bin/true", Dir: dir}); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "GPU") {
		t.Errorf("Command with a GPU policy: %v, want ErrUnavailable naming the GPU", err)
	}
	// The stage makes the check before it looks at the worker, so a worker
	// that does not exist shows which of the two refused.
	if err := RunStagePolicy(pol, filepath.Join(dir, "no-such-worker"), nil); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "GPU") {
		t.Errorf("the stage with a GPU policy: %v, want ErrUnavailable naming the GPU", err)
	}
	pol.GPU = false
	if _, _, err := Command(HelperConfig{Policy: pol, WorkerPath: "/usr/bin/true", Dir: dir}); err != nil {
		t.Errorf("a policy without the GPU: %v, want it to start", err)
	}
}
