# Confinement profile workbench

Build on Linux or macOS with `CGO_ENABLED=0 go -C profile build ./cmd/ntconfine-profile`.
The MIT workbench depends on the MIT client at v0.4.0. Supply the corresponding
external stage. The workbench adds no runtime model, network client or new
enforcement settings. Run experiments in a disposable guest with synthetic
fixtures, no host home, credentials, network, or container socket.

## Start with the reviewer suite

A reviewer installs the CLI, worker, stage, case executables and a JSON suite
in a root-owned directory. Use a dedicated non-root account for the runner.
The proposer gets a writable proposals directory only. Keep the grader and
its input closure in a separate, protected checkout or image. Do not give
the proposing account sudo, Docker access, ownership of the grader or write
access via ACLs. Pin the runner's command and suite path in trusted CI.
Protect scripts, interpreters, shared libraries and fixture content with
the guest image. List case-specific external files under `inputs` so their
content is included in review. Each grant needs fixed, protected parent
directories; put writable scratch areas in their own leaves.

The CLI verifies ownership, mode and effective write access for reviewer files
and every ancestor. It hashes the suite, case executables, listed inputs,
stage, worker and running CLI. The review digest also binds the rendered
policy and the profile's forbidden list. Rebuild or reinstall any hashed
binary and the reviewer must approve a new digest. This is local,
filesystem-backed authorization. Anyone who controls the reviewer account,
the trusted image or CI can change what it grades.

A profile lives in the consumer repo. See the [synthetic profile](testdata/smoke/profile.json)
and [reviewer suite](testdata/smoke/suite.json) for complete examples. Use
separate files per OS. Variables use `${NAME}` and come exclusively from the
suite. Give each grant its source, purpose, exposure and required-case IDs.
Record deliberately declined requests under `refused` with their reasons.
Limits are unsigned integers, switches are true, and path values are strings.
The executable needs its own explicit grant because the stage client would
otherwise add it. The profile's worker name must match the suite name.

## Commands and review

All commands take `-suite SUITE -profile PROFILE` and return JSON. Failure
has nonzero status. An approval is a separate reviewer-owned JSON file.

| Command | Result |
| --- | --- |
| `request` | Emit the exact rendered policy, digest and empty person field. Executes no worker. |
| `compare -baseline OLD` | Classify the candidate relative to the old profile on the current platform. |
| `run -approval FILE` | Run and repeat the required output checks. |
| `probe -approval FILE` | Run and repeat trusted refusal probes. |
| `minimize -approval FILE` | Try removing each grant and the suite's proposed narrower values, rerunning required cases and probes. Emit a candidate without writing it. |
| `check -approval FILE` | Require exact approval, run required, held-out and probe cases, then verify each ordinary grant's claimed removal evidence. |

The reviewer reads the request, verifies the policy and digest independently,
sets `person`, and installs the approval file outside the proposal workspace.
An agent cannot approve by putting its name in the proposal. Experiments may
run policies proved equal or tighter than the approved ceiling. A wider or
incomparable request needs a new human approval. A minimized result needs
its own approval for `check`. A required launch executable has structural
evidence. A resource ceiling whose removal raises the effective limit is
recorded as a restriction and retained. Other grants must demonstrate a
repeatable mismatch or clean EOF before readiness for each claimed required case. Minimization finds one
local result among the allowed experiments; ordering and interacting grants
can change the result.

## What Compare and the built-in refusals mean

Compare resolves existing paths, compares subtrees per access field, and
combines the direction of all changes. macOS executable grants name literal
files. On Linux, when either policy enables metadata operations and both
grant writes, changing the writable root set or toggling metadata requires
separate approval. The mount namespace can change which writes, renames
and links are possible even within a parent directory. Moving authority between unrelated
paths or capabilities gives Incomparable. An unresolved path is an error.
On Linux, comparison applies the engine defaults for zero limits, the
truncate permission implied by GPU, and the `connect(2)` refusal that the stage
applies only when GPU is set without a proxy socket (toggling GPU without a
proxy socket is therefore Incomparable, so like metadata with writable paths its
removal trial in `check` fails closed under a single exact approval). On macOS it ignores Linux-only rlimits,
metadata, signal and truncate switches. Distinct proxy endpoints are
incomparable. Compare assumes a stable host filesystem and the pinned
stage's semantics. A reflected field-coverage test requires an explicit
classification when the client adds a Policy field.

The built-in checks reject unsandboxed fallback, root, whole procfs, home
trees, cgroup controls, known credential and service locations, and grants
that cover those protected paths. Directory inventories reject credential
components, symlinks, sockets, multiply linked files, unreadable entries and
overly large trees. Linux checks alternate mounts of protected subtrees.
Inventory checks retain protected path prefixes even when the runner cannot
traverse a protected directory.
For an overbroad library directory, propose only the files the worker needs.
An individual file with multiple hard links also fails inspection. Install
a separate single-link copy of the required file in the reviewer-owned
fixture image, point the grant at that copy, and request approval again.
On Linux, anonymous namespace, pipe and socket mount objects remain protected
while unrelated grants can still be reviewed.
An application proxy needs the reviewer's exact `proxy_endpoint` and a real
socket. Inventory nonstandard credential stores, alternate mounts and service
endpoints under trusted `forbidden_paths`; the CLI cannot infer what an
arbitrary file contains or what a custom proxy does. Use a fixture filesystem
with no secrets or unreviewed alternate mounts. The client's
`CheckOutsideWritePaths` also protects the worker, stage, grader, approvals
and grading inputs. Profile-level forbidden field names can only add refusals.

## Consumer case contract

The workbench starts the worker under the rendered policy before invoking
the trusted case program. The case executable receives the worker connection
as a blocking socket at fd 3, the suite's argument list, an empty environment and working directory
`/`. The suite can supply worker arguments and a fixed worker working
directory. Cases implement their own application protocol, verify readiness
and compare actual output. Exit 0 means the expected output, exit 10 means
a verified mismatch, and exit 11 means clean EOF before the readiness message.
Malformed messages, I/O errors, other exit codes and timeouts abort. Every
baseline must pass. Repeated pre-readiness EOF on a removal trial retains
the grant and records the affected cases. This identifies a startup
dependency without attributing the EOF to a particular system call.
The runner closes the worker after each attempt. The existing stage and
process-group lifecycle limits still apply.

Case stdout may contain newline-delimited JSON observations with `operation`,
`path` and `errno` (EACCES or EPERM). Observations are bounded, sanitized,
labeled untrusted and never consulted for grading. Stderr is also bounded
and labeled. An errno is at most a probable explanation. Missing records
give no assurance of absent access. V1 does not collect system-wide traces.
Each case repeats at least twice. A changing verdict prevents a minimization
result. Cases must reset their synthetic state between attempts.

Run `task test-profile-linux` from the repo root for a disposable, offline
worker/approval integration test. Its root setup only installs synthetic
review inputs; the CLI, worker and oracle run as an unprivileged account.
