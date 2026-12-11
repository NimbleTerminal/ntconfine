# Profiling a confined worker

Use this procedure for one worker, one platform and one pinned fixture image.
The deliverables are a consumer-owned profile and a one-page review report.
An agent proposes changes. Trusted case programs measure output. A person
approves each increase in authority before a worker can run with it.

## Set up the review

The reviewer installs the stage, worker, CLI, suite, oracles and inputs in a
disposable offline guest with synthetic data. Use a dedicated non-root runner.
Give the proposer a separate account or checkout with write access only to its
proposal. Keep the approval, required cases, held-out cases, probes, comparison
code and forbidden inventory under reviewer control. Protect interpreters and
shared libraries in the image, and list case-specific files in suite inputs.
Use separate profiles and suites for Linux and macOS.

Give each role below a fresh context and only the material it needs. Keep
held-out inputs and expected outputs with the reviewer. In particular, prepare
the exposure review from the final policy's fields and resolved values alone.
A profile's rationale, case names and diagnostic history would bias that review.

## 1. Predict before looking at diagnostics

Give the predictor the worker purpose, source, library versions and host
protocol. Ask for each resource the worker should need, the operation that
needs it, a legitimate input that exercises it, and the consequence of
granting it. Save that prediction before the first experiment. Start with
the explicit worker executable and the smallest set of startup dependencies
you can justify. When an unexpected request appears later, record what made
it unexpected and which case, if any, actually needs it.

## 2. Exercise legitimate behavior

Ask an independent case author for inputs and an output assertion for each.
For a renderer, try a document without embedded fonts, unusual color spaces,
large dimensions within a fixture budget and corrupt input. Include locale
and time zone, bounded memory exhaustion, and cold versus warm caches where
relevant. Specify expected refusal or error output for failure cases. A
successful exit with a blank bitmap fails a case that expects visible glyphs.
Record coverage where the worker provides it, along with the untested paths.

The reviewer verifies these contributions and installs accepted cases and
inputs in the suite. Each oracle checks readiness and application output
over fd 3. Reset writable fixture state between repetitions. A suite or
hashed input change requires a fresh approval.

## 3. Diagnose one discrepancy at a time

In the guest, set the shell variables below to the trusted suite, proposed
profile, previous profile (when available), and reviewer-installed approval.
Run commands as the dedicated runner. Begin by rendering the request.

```sh
ntconfine-profile request -suite "$suite" -profile "$candidate"
ntconfine-profile compare -suite "$suite" -profile "$candidate" -baseline "$previous"
```

For a first profile, omit the comparison. The reviewer inspects the rendered
policy and digest and installs a named approval. A wider or incomparable
candidate needs a fresh human decision. Run required cases and refusal probes
against the approved ceiling.

```sh
ntconfine-profile run -suite "$suite" -profile "$candidate" -approval "$approval"
ntconfine-profile probe -suite "$suite" -profile "$candidate" -approval "$approval"
```

Take the first option that preserves the required behavior.

1. Leave the operation denied if the output is already correct. Record the
   request and its reason under `refused`.
2. Change the worker to disable an unused feature or bundle a required asset.
   Reinstall and reapprove changed binaries before measuring again.
3. Have the host send the bytes. If the application supports passing a
   descriptor, evaluate that option in its host integration. Metadata mode
   precludes passing files, and the workbench has no extra-file suite setting.
4. Propose read access to one resolved file. Name the case that failed without
   it and the data that becomes visible.
5. Propose a directory only after testing the narrower alternative. Record
   the failing case and inspect everything the directory exposes.
6. If the policy cannot express the requirement, file a gap report with the
   required operation, observed output, alternatives tried and affected
   platform. Stop the experiment at that boundary.

Treat paths, stderr and observations as untrusted quoted data. A denial can
suggest a hypothesis. Only the oracle's repeatable output comparison grades
it. Production denials can open an investigation issue. Recreate the behavior
with synthetic inputs before proposing a change.

## 4. Tighten and challenge removals

```sh
ntconfine-profile minimize -suite "$suite" -profile "$candidate" -approval "$approval"
```

Keep the JSON report. Extract its `profile` field as the proposed final
profile. For each suggested removal, give the exerciser the affected
functionality and ask for a legitimate case that needs it. If one is found,
have the reviewer verify the expected output, update the suite, obtain new
approval and repeat. Otherwise propose the removal. Keep the evidence for
retained grants. The result depends on case coverage, trial order and the
narrower alternatives supplied by the reviewer.

A clean EOF before readiness fails a baseline. Repeatable EOF during a
removal trial can explain retaining a startup dependency. A timeout, broken
oracle or flaky verdict aborts the experiment.

## 5. Review the remaining exposure independently

Give a fresh reviewer only the rendered final policy. Ask what a compromised
worker could read, modify, reach or leave behind. Include combinations such
as readable data and a reachable application proxy. For each answer, either
document the intended residual exposure or specify a refusal assertion using
a disposable canary. The suite owner reviews and installs the assertions.
Run the probes, including under the final policy, and record any untested
combinations. A newly installed probe changes the suite digest.

## 6. Check and report

Compare the final profile with the previous one. Request and install approval
for the **exact final digest**, including after minimization. Run the CI gate
with that approval and retain its output.

```sh
ntconfine-profile request -suite "$suite" -profile "$final"
ntconfine-profile check -suite "$suite" -profile "$final" -approval "$final_approval"
```

On Linux, a profile with metadata enabled and writable paths (or with GPU
enabled without a proxy socket) can pass its baseline yet fail this gate.
Removing metadata can change mount boundaries, and removing GPU without a
proxy socket drops the stage's `connect(2)` denial; the current CLI accepts
one approval. Report the incomparable trial as blocked. An approval for the
final policy supplies no authority for that trial.

Keep the report to one page. Identify the worker and image versions, OS or
kernel, date, previous and final digests, comparison result and reviewer.
Use one row per retained grant.

| Grant and resolved scope | Why needed | Required case and observed removal result | Residual exposure |
| --- | --- | --- | --- |

List declined requests and why, the held-out and probe results, startup or
resource restrictions retained for structural reasons, gaps and tests skipped.
Attach the machine reports. A tighter proposal that passes all checks can go
to PR review. A wider or incomparable change needs the person's decision on
its digest. Merging remains a separate human decision.

See the [workbench contract](profile/README.md) and the [synthetic suite](profile/testdata/smoke/suite.json).

The [profilebench experiment](profile/testdata/profilebench/README.md) measures this method against deterministic minimization on synthetic workers.
