# Security Integration: cgroup File Guard (Temporary)

[中文版](cgroup-security-integration-temp_zh.md)

> Ordinary-interception delivery on personal-fork branch `feature/sight/cgroup-file-guard`, code/test baseline `8f4a07e5e`. Rebuild this commit or a newer revision; do not reuse the initial deletion-only binary. Not a release or full read/write admission. Remove only this temporary guide pair before opening a PR; retain implementation code.

This delivery simplifies ordinary-path handling: commit logic and audit status are grouped by responsibility, verified object identities are reused without duplicate metadata reads, and full-admission experiments outside this delivery are removed. Safety checks, failed-update retention and regressions remain.

## 1. Integration scope

- `v1_memory` / `v2_unified`, not mixed within one execution instance; container roots and their descendants.
- Deletion only by default for exact files and same-mount trees. Explicit `coverage_mode=file_syscalls` supports ordinary file reads/writes and truncation, including previously opened FDs, without business freezing.
- Directory rules cover new files/directories, exact-name exclusions and existing directory-subtree exclusions. Exact files do not accept exclusions.
- One active Binding per container. Updates, failed-update retention, old-detach isolation, explicit detach and enforcer-worker restart have been tested.
- **Not currently enabled:** full read/write admission, existing-mapping guarantees, all asynchronous paths, cross-mount/symlink topology and whole-sidecar recovery. This is not a finding that they are permanently impossible. Tested io_uring UNLINKAT does not establish all asynchronous operations. This delivery implements bounded denial auditing, not every allowed access or permanent storage.

### Capability boundaries and remaining ownership

Sight implements ordinary file protection, but complete read/write admission remains unfinished. Gaps include both unimplemented Sight logic and actual limitations of candidate kernel paths. They cannot all be attributed to ACS, nor described as completed code awaiting a switch.

| Item | Delivery status | Assessment and ownership |
| --- | --- | --- |
| Ordinary file I/O, held FDs, truncation and same-mount directory deletion | Implemented and verified on the host within declared scope | Use file_syscalls or deletion-only mode; ACS deployment requires separate acceptance |
| Re-registration after recreation and worker-restart retention | Implemented within bounded scope | Trusted integration updates real configuration; Sight stays running. Historical roots count against eight slots; unlimited recreation is not guaranteed |
| Complete mapping inventory and check-to-commit race control | Sight has not implemented a complete safe design | Must inventory existing mappings and control races involving new mmap/mprotect, forks and incoming tasks during admission; unlocked scans are insufficient. Unsafe mappings may cause admission rejection, not forced revocation |
| All asynchronous entry points and preauthorized I/O | Unimplemented in Sight / complete coverage unverified | Request attribution, in-flight reconciliation and effective-time boundaries need per-entry design; one UNLINKAT test is insufficient |
| Arbitrary topology and object replacement | Not guaranteed in this delivery | Cross-mount/symlink/special-file and preexisting tree hard-link layouts reject. Externally replaced exact objects need reapply. Directory ancestry is bounded at 64 levels; deeper or unknown identities conservatively deny and may affect deep-directory access by target tasks |
| Locked VMA-reader candidate mechanisms | Blocked on this 5.10 host; alternatives not ruled out | raw/ordinary LSM/sleepable LSM reject bpf_find_vma and task_vma lacks BTF. Sight must first establish a safe design, the platform must verify required mechanisms, and Sight still needs inventory and check-to-commit race control. Neither mandatory upgrading nor upgrading alone is established |
| Bounded denial auditing | Implemented and verified | Kernel objects associate with Binding versions; pagination, loss detection and worker-restart retention are not persistent lossless complete auditing |
| Whole-holder/sidecar continuity and safe reclamation | Not delivered; not proven impossible | Reliable object retention, restoration/adoption and old-generation reclamation are needed. Existing pins are insufficient; do not transfer long-lived FD retention to SecCore |

Full-admission exploration is retained as verified limitation evidence, not experimental runtime entries in the ordinary delivery. The host sleepable control works while locked-VMA candidates do not; this neither generalizes to all 5.10/ACS nodes nor rules out all designs.

Intrinsic limits: file rules cannot retract data already read into memory or undo completed modifications. Existing file LSM hooks do not check every CPU access through an existing mapping. Admission must exclude unsafe mappings or reject installation, not treat installation as eliminating them. Scope covers registered roots and descendants only; outside-root migration, external execution services and same-process Session isolation are not automatically covered. Deployments where business code can tamper with control resources cannot promise reliable enforcement.

Normal-business constraints remain: no whole-business freezing, unrequested UID/permission/startup changes, or denial of unrelated targets/operations. Denying policy-prohibited access is intended. There is no zero-overhead promise, and the bounded observation does not establish production performance.

READY applies only to declared coverage. If complete mapping/asynchronous protection is required, full read/write remains unsupported_environment; ordinary mode is not a substitute for acceptance.

See the [interface contract](acs-cgroup-seccore-interface_zh.md) for complete fields and error codes.

## 2. Startup prerequisites

Business tasks and Sight must run in the same kernel, with active BPF-LSM and readable BTF. Sight needs effective BPF/PERFMON capabilities and sufficient memlock. Shared PID, privileged, SYS_ADMIN, SYS_PTRACE and long-lived SecCore FD retention are not required by this design.

A trusted integration source must supply an accessible real container-root cgroup directory and the correct business file view. A cgroup ID alone, or a same-named sidecar file, is insufficient. Objects come from trusted deployment configuration; this is not dynamic container discovery. Missing file views block enforcement integration.

From the repository's `src/agentsight/`, build the native Linux integration artifact with Rust, clang, bpftool and libbpf build dependencies:

```bash
cargo build -p agentsight-enforcer --bins --example cgroup_file_guard --features cgroup-file-guard --locked
```

Do not start `agentsight serve` or call this cgroup interface through HTTP 7396. This build defaults to a Mock backend for legacy PID commands; legacy health is not evidence of real enforcement.

Prepare a private control directory owned by Sight and not writable by others, and a `0600` deployment configuration such as `/run/agentsight/cgroup-deployment.json`. All identities and paths below are placeholders and must be replaced with trusted real objects:

```json
{
  "version": 1,
  "trusted_uid": 0,
  "targets": [{
    "target": {
      "registration_id": "00000000-0000-4000-8000-000000000010",
      "kernel_boot_id": "00000000-0000-4000-8000-000000000020",
      "pod_uid": "00000000-0000-4000-8000-000000000030",
      "container_id": "containerd://example-instance",
      "hierarchy": "v1_memory",
      "cgroup_id": "12345678901234567",
      "root_level": 2,
      "include_descendants": true,
      "file_view_generation": 1
    },
    "directory": "/example/agent-memory-cgroup",
    "view": "/example/agent-file-view"
  }]
}
```

`trusted_uid` is the control client's effective UID. The configuration's internal target is not the public registration request. Configuration is limited to 32 KiB and eight targets. `view` is the business path-resolution root: `/secret.txt` resolves beneath it. `root_level` is the full kernel hierarchy level, not scoped mount depth.

For a new/recreated container, the trusted deployment source atomically replaces the private configuration at the same path, then sends the minimal registration request. An unknown-root registration reloads and fully verifies configuration without restarting the holder or worker. Known-root retries verify retained objects independently of new configuration. Refresh only adds roots; it cannot change `trusted_uid`, `pin_directory`, or an existing instance/view. Omitting old entries does not detach them: explicit detach/release remains necessary. Root slots are not reused; the eight-root limit includes historical roots retained during the holder's lifetime. Capacity exhaustion rejects the request, not unlimited container-recreation support.

Preset sufficient memlock at deployment, then start with the prepared directory and real configuration. The restricted BPF/PERFMON test failed loading at 64 MiB and passed with an inherited unlimited ceiling; these are experimental conditions, not production defaults or preallocated memory.

```bash
AGENTSIGHT_CGROUP_CONFIG=/run/agentsight/cgroup-deployment.json \
AGENTSIGHT_ENFORCER_SOCKET=/run/agentsight/enforcer.sock \
./target/debug/agentsight-enforcer
```

This process is the Sight holder and starts an enforcer child that serves the UDS. Only child restart retains state; stopping the holder is outside the continuity guarantee. The socket is `0660`; clients need filesystem access and the configured `trusted_uid`. Same-UID testing is possible, but production isolation must prevent business containers from accessing control transport.

## 3. Control protocol and sequence

Use `AF_UNIX/SOCK_STREAM`, one request/response per connection. Send compact JSON followed by `\n`, at most 1 MiB; a five-second total client deadline is recommended. Complete request template:

```json
{
  "protocol_version": 5,
  "request_id": "00000000-0000-4000-8000-000000000001",
  "command": {
    "command": "cgroup",
    "params": {"version": 2, "operation": {"command": "get_capabilities"}}
  }
}
```

Replace `operation` below and use a new `request_id` per call:

| operation.command | operation.params | Result |
| --- | --- | --- |
| `get_capabilities` | Omit | Verify the required deletion, target/file/kernel/descendant and process-recovery capabilities |
| `register_cgroup_target` | kernel_boot_id, hierarchy, cgroup_id; optional root_level | Save Sight's registration_id; registration is not enforcement |
| `apply_cgroup_file_policy` | Policy below | First expected_generation=0; save successful generation |
| `get_binding` / `list_bindings` | get: binding_id; list: omit | Query real state; reconcile lost replies first |
| `get_cgroup_audit` | after_sequence (first 0), limit (1–64) | Bounded denial-event page; continue with next_sequence |
| `detach_cgroup_file_policy` | registration_id, binding_id, expected_generation | Explicitly remove this Binding |
| `release_cgroup_target` | registration_id | Release after detach; rejected with an active Binding |

Ordinary-read/write `operation.params` example; replace the registration ID with Sight's real response:

```json
{
  "registration_id": "00000000-0000-4000-8000-000000000010",
  "binding_id": "00000000-0000-4000-8000-000000000040",
  "policy_id": "security-file-policy",
  "policy_revision": "revision-1",
  "expected_generation": 0,
  "coverage_mode": "file_syscalls",
  "policy_mode": "enforce",
  "file_protection_policy": {
    "version": 1,
    "topology_mode": "static_at_apply",
    "targets": [{
      "path": "/secret.txt",
      "kind": "exact_file",
      "protections": {"read": true, "ordinary_write": true, "delete": false},
      "exclusions": []
    }]
  }
}
```

Require file_syscall_read_protection/file_syscall_write_protection=true. The still-false file_read_protection/ordinary_write_protection fields describe full guarantees. file_syscalls covers open, read/pread/readv, write/pwrite/writev, append, O_TRUNC and truncate/ftruncate. Directory enumeration and unrelated attributes are not denied as content operations. Existing mappings, all asynchronous paths and preauthorized in-flight operations remain outside the guarantee and appear in status gaps.

For deletion-only testing, omit coverage_mode (full by default) and use read=false, ordinary_write=false, delete=true. Full requests containing read/write remain rejected, not silently narrowed.

For directories, use `directory_tree` and a business directory path. Exclusions use `{ "path": "/protected/allowed", "kind": "exact_entry" }` or `directory_subtree`, strictly beneath the target. Name exclusions require an existing real parent; subtree exclusions require an existing same-mount directory. Unknown conditions reject the entire request, not silently narrow it.

Updates retain `policy_id` but use a new `binding_id` / `policy_revision` and the confirmed generation; never detach first. Retry a successful request with its original IDs and expected_generation. Old detach uses the old Binding's generation and does not remove the new version.

## 4. Success, failures and retries

Success data is `result.Ok.data.data`. Check `result.Ok.response=cgroup` and `result.Ok.data.response`; errors are `result.Err.code/message`.

| Result | Client action |
| --- | --- |
| Matching instance/Binding/revision/generation and coverage_mode, state=enforced, policy_committed=true, coverage_ready=true | Declared scope may be READY; file_syscalls must echo that mode and does not imply full mapping protection |
| Matching Binding, state=detached, policy_committed=false | Detach complete |
| registered or merely Ok | Not READY |
| degraded / committed_partial | Not READY; inspect gaps, do not automatically detach |
| invalid_request / unsupported_policy / unsupported_environment / unauthorized | Correct request, capability or deployment; do not blindly retry |
| generation_conflict / binding_conflict | Query before updating |
| Timeout, EOF, commit_indeterminate | Unknown outcome; get/list first, then decide whether to retry the same request; do not create a new Binding or detach first |

If audit is mandatory, verify audit_ready and page history_lost/kernel_dropped/malformed_events. audit_ready=true means the denial channel is healthy now, not permanent lossless storage. Global read/write gaps must not incorrectly reject a supported deletion-only request, nor excuse missing capabilities actually required by the request.

### Denial audit queries

Use operation `{"command":"get_cgroup_audit","params":{"after_sequence":0,"limit":64}}`. The successful inner response is audit, with events, next_sequence, oldest_sequence, history_lost, kernel_dropped and malformed_events. Events contain registration/Binding/policy versions, generation, monotonic time, actual inode/device/allocation generation, kernel PID/TID, operation bits and EPERM. parent_identity=true identifies the parent when a new entry lacks an inode. No contents or untrusted paths are recorded; PID is not authentication.

The kernel ring is 16 KiB, holder history is 128 events and pages are at most 64. Stale cursors report history_lost. Kernel loss or malformed/version-association errors make audit_ready=false without changing file rules or generation. Worker restart retains history; whole-holder exit does not. Clients needing persistence must save pages and check gaps; complete lossless history is not guaranteed.

## 5. Integration acceptance

- Target tasks and new forks receive EPERM deleting protected objects; unregistered containers/unprotected files work normally.
- Deletion-only rules allow ordinary read/write. Ordinary mode independently denies reads or writes, verifies held FDs and truncation, and allows directory enumeration/metadata. Directory descendants inherit protection, exclusions work and overlapping targets remain deny-first.
- Failed installation retains old protection; late old detach does not remove a successful new version.
- Reconcile a lost apply reply and retry without incrementing generation twice.
- Kill the **enforcer child**, wait for the holder to restart it, and verify unchanged registration/policy/generation and real deletion denial. Whole-sidecar restart is not covered.
- Explicit detach allows deletion; active Binding prevents release; container destruction/recreation does not reuse old registration.

Repeatable source checks on the 5.10 test machine:

```bash
python3 crates/agentsight-enforcer/tests/cgroup_delete_native_live.py target/debug/agentsight-enforcer
python3 crates/agentsight-enforcer/tests/cgroup_directory_native_live.py target/debug/agentsight-enforcer
python3 crates/agentsight-enforcer/tests/cgroup_syscall_native_live.py target/debug/agentsight-enforcer
```

Run on a test machine permitting isolated cgroups/namespaces and active BPF-LSM, with `cc` for the deletion fixture. Fixtures touch random cgroups/synthetic files, exit owned processes, unload non-pinned hooks and retain evidence/empty directories. Add `--v2` for the unified hierarchy; ACS migration is not required.

Verified per hierarchy: 112 ordinary-read/write and denial-audit checks (including old-root destruction, same-path recreation, stale-identity rejection and new-identity enforcement), 92 exact-deletion/configuration-refresh/denial-audit checks and 38 directory-deletion checks. The ordinary fixture retains evidence that existing mappings remain accessible; this is not a full guarantee. Thirty takeover checks verify that missing truncation hooks reject adoption while retaining old rules, never automatically clearing pins. Eight kernel maps include the audit ring/loss counter; adoption rejects old pins missing new maps without clearing them. Actual ACS containers, the SecCore client, all asynchronous paths and complete read/write support require separate acceptance. Do not use as unverified production protection.
