# Security Integration: cgroup File Guard (Temporary)

[中文版](cgroup-security-integration-temp_zh.md)

> For branch `feature/sight/cgroup-file-guard`, rebuild code baseline `e867836c1` or newer with nested capabilities. Cgroup requests omit the inner version; outer protocol_version=5 is unchanged. Not a release. Remove this temporary guide pair before opening a PR.

## 1. Implemented features

- Supports v1_memory and v2_unified, not mixed in one instance; covers registered roots and existing/new descendants.
- Ordinary I/O: explicit coverage_mode=file_syscalls denies file reads, writes, append and truncation, including previously opened FDs, without freezing business tasks.
- Deletion: exact files and same-mount directory trees. Directories cover new files/subdirectories and exact-name/existing-subtree exclusions; exact files do not accept exclusions.
- One active Binding: atomic version replacement, failed-update retention, old-detach isolation, queries, explicit detach and release.
- Container recreation: update trusted configuration and register the new identity without restarting Sight. Enforcer-worker restart retains registration and protection.
- Denial auditing: real kernel events associate with Binding versions, with pagination, loss detection and worker-restart retention.

### Capability boundaries

| Unimplemented or limited | Current behavior |
| --- | --- |
| Full read/write admission | cgroup.coverage_modes excludes full; full requests containing read/write reject. Existing mappings may still access contents |
| Other file entry points and in-flight operations | All asynchronous paths and unlisted ioctl/special-filesystem operations are not guaranteed; preauthorized operations, already-read data and completed changes cannot be retracted |
| Whole-holder/sidecar exit continuity | Continuous protection or recovery is not guaranteed; only worker restart with a live holder is covered |
| Arbitrary file topology | Cross-mount, symlink, special-file and preexisting tree hard-link layouts reject. Replaced exact objects or changed identities need reapply; there is no automatic tracking |
| File-directory depth | Ancestry is bounded at 64 levels; deeper/unknown identities conservatively deny and may affect deep-directory access by target tasks |
| Unlimited updates/automatic safe reclamation | Eight roots including history, 256 Binding records, 4096 rules/boundaries and 4096 held references including history, and 512 KiB policy metadata. Exhaustion rejects |
| Outside-scope access | Outside-root migration, external execution services and same-process Session isolation are not automatically covered. Business tasks must not access/tamper with control resources |
| Complete audit/performance guarantees | Not all allows or automatic permanent storage, no lossless-history guarantee, no zero-overhead or unverified production-performance promise |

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

After recreation, the trusted integration source atomically updates private configuration at the same path, then registers the new cgroup identity. Sight verifies new objects and generates a new registration_id without restarting. Explicit detach/release remains necessary for the old instance; omission does not detach. Refresh cannot change trusted_uid, pin_directory or an existing instance/view.

Preset and verify sufficient memlock before startup; no fixed ceiling establishes capacity:

```bash
AGENTSIGHT_CGROUP_CONFIG=/run/agentsight/cgroup-deployment.json \
AGENTSIGHT_ENFORCER_SOCKET=/run/agentsight/enforcer.sock \
./target/debug/agentsight-enforcer
```

This process is the Sight holder and starts an enforcer child that serves the UDS. Only child restart retains state; stopping the holder is outside the continuity guarantee. The socket is 0660; clients need filesystem access and the configured trusted_uid. There is no additional SecCore-process or per-tenant Binding authorization. Business containers must not access control transport.

## 3. Control protocol and sequence

Use `AF_UNIX/SOCK_STREAM`, one request/response per connection. Send compact JSON followed by `\n`, at most 1 MiB; a five-second total client deadline is recommended. Complete request template:

```json
{
  "protocol_version": 5,
  "request_id": "00000000-0000-4000-8000-000000000001",
  "command": {
    "command": "cgroup",
    "params": {"operation": {"command": "get_capabilities"}}
  }
}
```

Replace `operation` below and use a new `request_id` per call:

| operation.command | operation.params | Result |
| --- | --- | --- |
| `get_capabilities` | Omit | Read cgroup operations/coverage_modes and verify object, directory, descendant, recovery and audit capabilities |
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

Read result.Ok.data.data.cgroup: require read/write as requested and file_syscalls in coverage_modes. The four legacy flat read/write fields are removed; PID still uses its existing health. file_syscalls covers open, read/pread/readv, write/pwrite/writev, append, O_TRUNC and truncate/ftruncate. Directory enumeration and unrelated attributes are not denied as content operations. Existing mappings, all asynchronous paths and preauthorized in-flight operations remain outside the guarantee and appear in status gaps.

For deletion-only testing, check cgroup.delete and the exact-file/directory deletion capabilities. Omit coverage_mode (full by default) and use read=false, ordinary_write=false, delete=true; coverage_modes limits read/write only, not deletion-only policies. Full read/write requests reject as a whole, without silent narrowing.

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

If audit is required, check audit_ready and page loss fields together; audit_ready=true only means the denial channel is healthy now.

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

These features were verified on the host's Linux 5.10 v1/v2 setup; actual ACS deployment requires separate acceptance. Old pins missing current maps/hooks or with incompatible ABI reject adoption, without automatic clearing.
