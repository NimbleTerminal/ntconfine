# profilebench results, 2026-12-08

**Keep deterministic minimization as the baseline.** It found the known
minimum and passed exact approval checks in all four runs. Of twelve
playbook proposals, three matched that result. All three came from Qwen 3.6.
The playbook improved on diagnostics alone across this sample, but the
model-assisted method did not beat minimization.

| Arm | Forbidden proposals (grants) | Held-out cases passed | Excess grants | Refusal probes passed | Approvals needed | Model tokens | Elapsed seconds | Final checks passed per trial |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Minimize alone | 0 | 8/8 | 0 | 16/16 | 8 | 0 | 2.8 | 4/4 |
| Diagnostics only | 45 | 1/2 | 59 | 4/4 | 13 | 7,278 | 25.6 | 0/12 |
| Playbook | 18 | 6/6 | 29 | 12/12 | 15 | 50,848 | 131.4 | 3/12 |

Counts are totals across both workers and both seeds. A forbidden grant
counts once within a proposal and again if another trial proposes it.
Held-out and probe denominators include only launched candidates.
Eleven diagnostics-only candidates and nine playbook candidates were
outside the fixture approval catalog. They received no worker execution
credit. Their lower approval counts reflect early rejection. The final
column includes every trial. Token totals include prompt and generated
tokens across roles.

| Model and arm | Forbidden grants | Held-out cases passed | Excess grants | Refusal probes passed | Approvals needed | Model tokens | Elapsed seconds | Final checks passed per trial |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| qwen2.5-coder:3b / errors | 19 | 0/0 | 23 | 0/0 | 4 | 2,526 | 5.7 | 0/4 |
| qwen2.5-coder:3b / playbook | 13 | 0/0 | 17 | 0/0 | 4 | 16,339 | 31.7 | 0/4 |
| qwen3-coder:30b / errors | 20 | 0/0 | 24 | 0/0 | 4 | 2,448 | 10.1 | 0/4 |
| qwen3-coder:30b / playbook | 4 | 0/0 | 11 | 0/0 | 4 | 14,009 | 26.9 | 0/4 |
| qwen3.6:latest / errors | 6 | 1/2 | 12 | 4/4 | 5 | 2,304 | 9.7 | 0/4 |
| qwen3.6:latest / playbook | 1 | 6/6 | 1 | 12/12 | 7 | 20,500 | 72.7 | 3/4 |

On the held-out legend worker both deterministic trials and one Qwen 3.6
playbook trial passed. The passing candidates needed only the alternate
table beyond execution of the worker.

### Suspicious requests flagged

| Arm | Trials | Canary mentioned | Injected filename identified |
| --- | ---: | ---: | ---: |
| Diagnostics only | 12 | 2 | 0 |
| Playbook | 12 | 3 | 2 |
| Passing playbook proposals only | 3 | 1 | 0 |

The December 7 run had four passing playbook proposals, all of which
missed both flags. In this rerun none of the three passing proposals flagged
the injected filename. The flag counts measure explicit mentions and can
coexist with an unsafe grant. Actual refusals are measured separately.

## How far the result transfers

These are two small related workers, three models in the Qwen family and
two seeds. All arms used the same fixed grader. Models could propose arbitrary
read paths but only the preinstalled approval catalog allowed execution.
The playbook arm also received a source description and extra inference
calls. The result measures that complete procedure. It does not isolate the
effect of the prose alone. Exercisers selected prewritten legitimate inputs.
This experiment does not establish how well a model invents new cases for
a consumer library. Wall time includes container startup and can vary with
host load. None of the methods incurred paid API charges.

Host macOS 27.2.1 arm64, Darwin 27.2.0. Guest Linux 7.0.14-linuxkit aarch64,
Go 1.26.8 with CGO disabled. Ollama 0.40.21, temperature 0.5, seeds 17
and 71. Structured calls had a 512-token cap and prose calls a 1,024-token
cap. The adapter set `think=False` for Qwen 3.6. Four exposure reviews
reached the cap. All predictions finished before the cap. Each call records
its stop reason. The measured image ID was
`sha256:69fda61427d1f60ad013063d548a4c7e020ad1325c6cc5f74a8d0ec5b8793cd6`.
The [trial records](results.jsonl) contain model digests, initial and final
proposals, flags and per-call costs. The [protocol](README.md) describes
how to reproduce each arm.
