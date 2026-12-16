# Security Integration: cgroup File Guard (Temporary)

[中文版](cgroup-security-integration-temp_zh.md)

> For integration testing on the personal fork's `feature/sight/cgroup-file-guard` branch, code baseline `7fcfaa210`. Not a release. Remove this temporary note and its Chinese companion before opening a PR; retain implementation code.

## 1. Integration scope

- `v1_memory` / `v2_unified`, not mixed within one execution instance; container roots and their descendants.
- **Deletion only** for exact files and same-mount directory trees: `delete=true`, `read=false`, `ordinary_write=false`.
- Directory rules cover new files/directories, exact-name exclusions and existing directory-subtree exclusions. Exact files do not accept exclusions.
- One active Binding per container. Updates, failed-update retention, old-detach isolation, explicit detach and enforcer-worker restart have been tested.
- **Unsupported:** complete read/write admission, cross-mount/symlink topology and whole-sidecar recovery. Tested io_uring UNLINKAT does not establish all asynchronous operations; audit is unavailable.

See the [interface contract](acs-cgroup-seccore-interface_zh.md) for complete fields and error codes.

## 2. Startup prerequisites

Business tasks and Sight must run in the same kernel, with active BPF-LSM and readable BTF. Sight needs effective BPF/PERFMON capabilities and sufficient memlock. Shared PID, privileged, SYS_ADMIN, SYS_PTRACE and long-lived SecCore FD retention are not required by this design.

A trusted integration source must supply an accessible real container-root cgroup directory and the correct business file view. A cgroup ID alone, or a same-named sidecar file, is insufficient. Objects currently require startup configuration; this is not dynamic container discovery. Missing file views block enforcement integration.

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
| `detach_cgroup_file_policy` | registration_id, binding_id, expected_generation | Explicitly remove this Binding |
| `release_cgroup_target` | registration_id | Release after detach; rejected with an active Binding |

First policy's `operation.params` example; replace the registration ID with Sight's real response:

```json
{
  "registration_id": "00000000-0000-4000-8000-000000000010",
  "binding_id": "00000000-0000-4000-8000-000000000040",
  "policy_id": "security-delete-policy",
  "policy_revision": "revision-1",
  "expected_generation": 0,
  "policy_mode": "enforce",
  "file_protection_policy": {
    "version": 1,
    "topology_mode": "static_at_apply",
    "targets": [{
      "path": "/secret.txt",
      "kind": "exact_file",
      "protections": {"read": false, "ordinary_write": false, "delete": true},
      "exclusions": []
    }]
  }
}
```

For directories, use `directory_tree` and a business directory path. Exclusions use `{ "path": "/protected/allowed", "kind": "exact_entry" }` or `directory_subtree`, strictly beneath the target. Name exclusions require an existing real parent; subtree exclusions require an existing same-mount directory. Unknown conditions reject the entire request, not silently narrow it.

Updates retain `policy_id` but use a new `binding_id` / `policy_revision` and the confirmed generation; never detach first. Retry a successful request with its original IDs and expected_generation. Old detach uses the old Binding's generation and does not remove the new version.

## 4. Success, failures and retries

Success data is `result.Ok.data.data`. Check `result.Ok.response=cgroup` and `result.Ok.data.response`; errors are `result.Err.code/message`.

| Result | Client action |
| --- | --- |
| Matching instance/Binding/revision/generation, state=enforced, policy_committed=true, coverage_ready=true | Deletion protection may be READY; verify real operations too |
| Matching Binding, state=detached, policy_committed=false | Detach complete |
| registered or merely Ok | Not READY |
| degraded / committed_partial | Not READY; inspect gaps, do not automatically detach |
| invalid_request / unsupported_policy / unsupported_environment / unauthorized | Correct request, capability or deployment; do not blindly retry |
| generation_conflict / binding_conflict | Query before updating |
| Timeout, EOF, commit_indeterminate | Unknown outcome; get/list first, then decide whether to retry the same request; do not create a new Binding or detach first |

If audit is mandatory, require `audit_ready=true`; it is currently unavailable. Global read/write gaps must not incorrectly reject a supported deletion-only request, nor excuse missing capabilities actually required by the request.

## 5. Integration acceptance

- Target tasks and new forks receive EPERM deleting protected objects; unregistered containers/unprotected files work normally.
- Deletion-only rules allow ordinary read/write; directory descendants inherit protection, exclusions work and overlapping targets remain deny-first.
- Failed installation retains old protection; late old detach does not remove a successful new version.
- Reconcile a lost apply reply and retry without incrementing generation twice.
- Kill the **enforcer child**, wait for the holder to restart it, and verify unchanged registration/policy/generation and real deletion denial. Whole-sidecar restart is not covered.
- Explicit detach allows deletion; active Binding prevents release; container destruction/recreation does not reuse old registration.

Repeatable source checks on the 5.10 test machine:

```bash
python3 crates/agentsight-enforcer/tests/cgroup_delete_native_live.py target/debug/agentsight-enforcer
python3 crates/agentsight-enforcer/tests/cgroup_directory_native_live.py target/debug/agentsight-enforcer
```

Run on a test machine permitting isolated cgroups/namespaces and active BPF-LSM, with `cc` for the deletion fixture. Fixtures touch random cgroups/synthetic files, exit owned processes, unload non-pinned hooks and retain evidence/empty directories. Add `--v2` for the unified hierarchy; ACS migration is not required.

Verified: 61 exact-file checks and 38 directory checks each for v1/v2. Actual ACS containers, the SecCore client, all asynchronous paths and complete read/write support require separate acceptance. Do not use as unverified production protection.
