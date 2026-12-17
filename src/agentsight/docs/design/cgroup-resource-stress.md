# AgentSight cgroup File Guard Resource Stress Test

[中文版](cgroup-resource-stress_zh.md)

## Conclusion

Ordinary cgroup interception, state queries and worker recovery remained effective under this short stress run. With eight roots, 512 active rules and 4096 retained entries including historical generations, holder+worker peak PSS was **5.07 MiB** and summed RSS **11.09 MiB**. A further update returned capacity_exceeded without removing existing protection.

**Auditing is not lossless under this load.** High-rate denials could not all enter the kernel ring: kernel_dropped increased, audit_ready=false, and history retained at most 128 events. Target reads were still denied, but those 128 records cannot reconstruct the complete access history.

## Environment and method

- Product baseline: personal ANOLISA branch feature/sight/cgroup-file-guard; the previously built Release artifact corresponds to 206e96a78, with cgroup code baseline e867836c1.
- Linux 5.10.134-19.2.an8.x86_64, 16 available logical CPUs; shared test host, not a dedicated production node.
- Only agentsight-enforcer holder and worker ran with cgroup-file-guard. Legacy PID backend was Mock; no trace, serve, Dashboard or LLM collection.
- Holder had only BPF/PERFMON and NoNewPrivs=1. Owned fixtures inherited unlimited memlock and nofile=65535. These are test conditions, not production defaults or preallocated memory.
- Fresh isolated cgroups and synthetic files per scenario. Idle sampling lasted 10 seconds; pressure phases lasted 30 seconds. smaps_rollup and CPU ticks were sampled every 0.5 seconds.
- Readers preopened one file and repeatedly issued one-byte pread. One reader per root accessed the same hot file in that root; the 64 policy files were not uniformly accessed.
- A reader in an unregistered root accessed the same file as an allow control. Readers/Python controller are excluded from enforcer RSS/PSS and CPU; target-reader CPU is reported separately.
- One latency sample per 256 preads, with at most 4096 reservoir samples per reader. Values include Python, timing and exception overhead, not pure kernel-hook latency. Query latency is complete UDS get_binding round-trip; update latency is complete apply round-trip.
- PSS apportions shared pages; summed RSS double-counts shared pages. These snapshots are not deployment memory limits.

## Resource results

MiB; steady-state memory columns use sampling maxima. CPU uses one logical core=100%; values above 100% consume multiple cores.

| Scenario | Roots/files per root/versions | Active/retained rules | Readers | Peak PSS | Peak RSS | Mean enforcer CPU | Mean target CPU |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| v1 idle | 1/0/0 | 0/0 | 0 | 4.59 | 10.61 | 0.00% | — |
| v1 single rule | 1/1/1 | 1/1 | 1 | 4.72 | 10.74 | 0.13% | 99.05% |
| v1 multiple roots | 8/64/1 | 512/512 | 8 | 4.78 | 10.80 | 0.26% | 791.67% |
| v1 retained-generation capacity | 8/64/8 | 512/4096 | 8 | 5.07 | 11.09 | 0.26% | 788.12% |
| v2 retained-generation capacity | 8/64/8 | 512/4096 | 8 | 5.06 | 11.08 | 0.33% | 787.48% |

The largest scenario had 64 Binding-version records and 4096 retained file references; estimated serialized policy metadata was 499584 bytes (487.88 KiB), with 4162 holder FDs. Historical generations are not automatically reclaimed during updates, so updates are not unlimited.

Holder VmHWM was approximately **15.20 MiB**, a historical RSS high-water mark including startup/installation, not a simultaneous combined-process peak. Steady-state PSS alone is insufficient for choosing a memory limit.

The eight BPF maps reported **2392064 bytes (2.28 MiB)** of bytes_memlock accounting in every scenario. Rule maps use NO_PREALLOC; this fixed accounting does not fully measure dynamic entry allocation, programs, links or retained kernel file references. It is not total physical kernel memory; ring-mapped pages may overlap RSS/PSS, so the values must not be added blindly.

**Low enforcer CPU does not mean zero enforcement CPU.** LSM executes in target syscall context; that cost is charged to target readers. Their CPU also includes the Python generator, so it is not an isolated BPF incremental-overhead measurement.

## Throughput and latency

Throughput counts target calls receiving denials, not audit ingestion or persistence.

| Scenario | Denied reads/second | pread P50/P95/P99 (μs) | Query P95 (ms) | apply P50/P95 (ms) |
| --- | ---: | --- | ---: | --- |
| v1 single rule | 552191 | 1.82 / 1.91 / 2.73 | 2.44 | 26.35 / 26.35 |
| v1 multiple roots | 3442452 | 2.16 / 3.44 / 4.16 | 1.21 | 33.85 / 40.53 |
| v1 retained-generation capacity | 3267469 | 2.23 / 3.76 / 4.44 | 8.64 | 29.97 / 39.34 |
| v2 retained-generation capacity | 3356189 | 2.17 / 3.62 / 4.44 | 9.22 | 30.02 / 41.13 |

Single-rule apply has only one observation; its P95 is not a stable quantile. Other apply samples come from sequential root/version installation, not concurrent-update stress. Installation completes before each 30-second read-pressure phase.

## Auditing and behavioral checks

| Scenario | Total target reads | kernel_dropped | Retained events | malformed_events | audit_ready |
| --- | ---: | ---: | ---: | ---: | --- |
| v1 single rule | 16565760 | 16494810 | 128 | 0 | false |
| v1 multiple roots | 103274496 | 103161497 | 128 | 0 | false |
| v1 retained-generation capacity | 98024832 | 97915230 | 128 | 0 | false |
| v2 retained-generation capacity | 100686592 | 100579913 | 128 | 0 | false |

- Every target pread returned EPERM, with zero allowed target calls or unexpected errors. All outside-root control reads were allowed.
- Queries under pressure retained enforced, coverage_ready=true and the correct generation. audit_ready=false did not remove rules.
- Both capacity scenarios dumped 4096 actual rules entries. The next update returned capacity_exceeded for retained-reference exhaustion; all eight roots retained their prior generation and enforced status.
- Restarting only the owned enforcer worker preserved state/generation for all eight roots; a fresh read on the first target verified real denial. The holder stayed running.
- Owned processes exited and non-pinned hooks unloaded. Synthetic evidence and empty cgroups were retained; existing services/global pins were untouched.

## Reproduction

Run from src/agentsight on a test host allowing isolated cgroups/namespaces, active BPF-LSM, readable BTF, Rust/libbpf build dependencies and bpftool. Test environments only.

```bash
cargo build --release -p agentsight-enforcer --features cgroup-file-guard --locked --offline
python3.11 crates/agentsight-enforcer/tests/cgroup_resource_stress.py target/release/agentsight-enforcer
python3.11 crates/agentsight-enforcer/tests/cgroup_resource_stress.py target/release/agentsight-enforcer --v2
```

The v1 run executes four scenarios; --v2 mounts a unified hierarchy in a private mount namespace and runs only the capacity comparison. The script prints the result.json path. Raw evidence remains in host directories sight-resource-stress-717bc0526921 (v1) and sight-resource-stress-4f193f9a7a22 (v2); large raw samples were not uploaded.

## Boundaries

This report covers ordinary cgroup Release behavior for hot-file pread, short concurrent load and retained-generation capacity only. It does not establish long-term leak freedom, production SLOs, complete syscall/asynchronous/existing-mapping coverage, durable lossless auditing, whole-holder/sidecar continuity or Session isolation. Actual ACS deployment requires separate acceptance.

Uncommitted Session-isolation development appeared in the worktree after these runs. It was not rebuilt or included in this test and is not validated by this report. See the [integration contract](acs-cgroup-seccore-interface_zh.md) for ordinary coverage.
