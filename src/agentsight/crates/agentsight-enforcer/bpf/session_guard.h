// SPDX-License-Identifier: GPL-2.0
// 候选会话域独立于旧 PID/容器规则；未知身份只拒绝已登记私有目录。
#ifndef SIGHT_SESSION_GUARD_H
#define SIGHT_SESSION_GUARD_H
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#define EPERM 1
struct session_root { __u64 id; __u32 level, hierarchy; };
struct instance_key { __u64 start; __u32 tgid, pad; };
struct instance_value { __u32 instance, domain; __u64 pidns; __u32 level, pad; };
struct carrier_entry { __u64 sequence, owner; __u8 identity[32]; __u32 role, state; __u64 reserved; };
_Static_assert(sizeof(struct carrier_entry) == 64, "session carrier stride");
// 内层模板显式固定大小，避免旧 libbpf 对匿名模板的 BTF 前向类型解析失败。
struct carrier_array { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1024); __uint(map_flags, BPF_F_MMAPABLE); __uint(key_size, 4); __uint(value_size, 64); };
struct { __uint(type, BPF_MAP_TYPE_HASH_OF_MAPS); __uint(max_entries, 64); __type(key, __u32); __array(values, struct carrier_array); } carriers SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 8); __type(key, __u32); __type(value, struct session_root); } session_roots SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 64); __type(key, struct instance_key); __type(value, struct instance_value); } runtime_instances SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 64); __type(key, __u32); __type(value, __u64); } observed_instances SEC(".maps");
struct task_key { __u64 task, start; };
struct session_tag { __u8 identity[32]; __u32 instance, domain, valid, source; };
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(map_flags, BPF_F_NO_PREALLOC); __uint(max_entries, 4096); __type(key, struct task_key); __type(value, struct session_tag); } inherited_sessions SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(map_flags, BPF_F_NO_PREALLOC); __uint(max_entries, 4096); __type(key, __u64); __type(value, struct session_tag); } pending_exec SEC(".maps");
struct authorization_key { __u8 identity[32]; __u32 instance, pad; };
struct authorization_value { __u64 version, deadline; __u32 active, pad; };
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(map_flags, BPF_F_NO_PREALLOC); __uint(max_entries, 256); __type(key, struct authorization_key); __type(value, struct authorization_value); } session_active SEC(".maps");
struct scope_key { __u64 ino; __u32 dev, generation, domain, pad; };
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(map_flags, BPF_F_NO_PREALLOC); __uint(max_entries, 4096); __type(key, struct scope_key); __type(value, __u32); } private_scopes SEC(".maps");
struct grant_key { struct authorization_key authorization; __u64 version, ino; __u32 dev, generation; };
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(map_flags, BPF_F_NO_PREALLOC); __uint(max_entries, 4096); __type(key, struct grant_key); __type(value, __u32); } session_grants SEC(".maps");
struct session_audit { __u64 timestamp, pid_tgid, inode, version; __u8 identity[32]; __u32 instance, domain, operation, reason, source, pad; };
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 16384); } session_events SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } session_errors SEC(".maps");
static __always_inline void session_error(void)
{
    __u32 zero = 0;
    __u64 *errors = bpf_map_lookup_elem(&session_errors, &zero);
    if (errors) __sync_fetch_and_add(errors, 1);
}
static __always_inline __u32 session_root_match(struct task_struct *task, __u32 index)
{
    struct session_root *root = bpf_map_lookup_elem(&session_roots, &index);
    if (!root || !root->id || root->level >= 4096) return 0;
    struct css_set *set = BPF_CORE_READ(task, cgroups);
    if (!set) return 0;
    struct cgroup *cg = NULL;
    if (root->hierarchy) cg = BPF_CORE_READ(set, dfl_cgrp);
    else {
        __u32 memory = bpf_core_enum_value(enum cgroup_subsys_id, memory_cgrp_id);
        struct cgroup_subsys_state *css = NULL;
        if (memory >= CGROUP_SUBSYS_COUNT || bpf_probe_read_kernel(&css, sizeof(css), &set->subsys[memory]) || !css) return 0;
        cg = BPF_CORE_READ(css, cgroup);
    }
    int level = cg ? BPF_CORE_READ(cg, level) : -1;
    if (level < 0 || (__u32)level < root->level) return 0;
    __u64 ancestor = 0;
    __u32 offset = __builtin_preserve_field_info(cg->ancestor_ids, 0);
    if (bpf_probe_read_kernel(&ancestor, 8, (char *)cg + offset + (__u64)root->level * 8)) { session_error(); return 0; }
    return ancestor == root->id ? index + 1 : 0;
}
static __always_inline __u32 session_domain(struct task_struct *task)
{
    __u32 domain;
    if ((domain = session_root_match(task, 0))) return domain;
    if ((domain = session_root_match(task, 1))) return domain;
    if ((domain = session_root_match(task, 2))) return domain;
    if ((domain = session_root_match(task, 3))) return domain;
    if ((domain = session_root_match(task, 4))) return domain;
    if ((domain = session_root_match(task, 5))) return domain;
    if ((domain = session_root_match(task, 6))) return domain;
    return session_root_match(task, 7);
}
static __always_inline struct task_key session_task_key(struct task_struct *task)
{
    struct task_key key = { .task = (__u64)task };
    key.start = BPF_CORE_READ(task, start_boottime);
    return key;
}
// 在当前真实 task 上对齐已登记 namespace，不依赖 sidecar 的 /proc 或共享 PID。
static __always_inline __u32 local_task_pid(struct task_struct *task, const struct instance_value *instance)
{
    struct pid *pid = BPF_CORE_READ(task, thread_pid);
    unsigned int level = pid ? BPF_CORE_READ(pid, level) : 0;
    if (!pid || instance->level > level || instance->level >= 32) return 0;
    struct upid number = {};
    if (bpf_probe_read_kernel(&number, sizeof(number), &pid->numbers[instance->level])) return 0;
    __u32 inum = number.ns ? BPF_CORE_READ(number.ns, ns.inum) : 0;
    return inum == instance->pidns && number.nr > 0 ? number.nr : 0;
}
static __always_inline struct session_tag task_session(struct task_struct *task, __u32 domain)
{
    struct session_tag result = { .domain = domain };
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    if (leader) {
        struct instance_key instance_key = { .start = BPF_CORE_READ(leader, start_boottime), .tgid = BPF_CORE_READ(task, tgid) };
        struct instance_value *instance = bpf_map_lookup_elem(&runtime_instances, &instance_key);
        if (instance && instance->domain == domain) {
            // 显式登记的新 Runtime 使用自己的载体，不借用创建时继承的父会话。
            result.instance = instance->instance; result.source = 1;
            __u32 tid = local_task_pid(task, instance), tgid = local_task_pid(leader, instance);
            if (!tid || !tgid) { session_error(); return result; }
            __u64 observed = instance_key.start;
            bpf_map_update_elem(&observed_instances, &result.instance, &observed, BPF_ANY);
            void *carrier = bpf_map_lookup_elem(&carriers, &result.instance);
            if (!carrier) return result;
            __u32 index = tid % 1024;
            struct carrier_entry *row = bpf_map_lookup_elem(carrier, &index);
            if (!row) return result;
            __u64 first = *(volatile __u64 *)&row->sequence;
            if (!first || (first & 1)) return result;
            struct carrier_entry snapshot = {};
            if (bpf_probe_read_kernel(&snapshot, sizeof(snapshot), row)) return result;
            __u64 second = *(volatile __u64 *)&row->sequence;
            if (first != second || first != snapshot.sequence || (second & 1)
                || snapshot.owner != ((__u64)tgid << 32 | tid) || snapshot.state != 1 || snapshot.role != 1 || snapshot.reserved) return result;
            __builtin_memcpy(result.identity, snapshot.identity, 32); result.valid = 1;
            return result;
        }
    }
    struct task_key key = session_task_key(task);
    struct session_tag *inherited = bpf_map_lookup_elem(&inherited_sessions, &key);
    if (inherited && inherited->domain == domain) return *inherited;
    if (leader) {
        struct task_key leader_key = session_task_key(leader);
        inherited = bpf_map_lookup_elem(&inherited_sessions, &leader_key);
        if (inherited && inherited->domain == domain) return *inherited;
    }
    return result;
}
static __always_inline int session_denied(struct session_tag tag, __u32 operation, __u32 reason, __u64 inode, __u64 version)
{
    struct session_audit *event = bpf_ringbuf_reserve(&session_events, sizeof(*event), 0);
    if (!event) { session_error(); return -EPERM; }
    __builtin_memset(event, 0, sizeof(*event));
    event->timestamp = bpf_ktime_get_ns(); event->pid_tgid = bpf_get_current_pid_tgid();
    event->inode = inode; event->version = version; event->instance = tag.instance;
    event->domain = tag.domain; event->operation = operation; event->reason = reason; event->source = tag.source;
    __builtin_memcpy(event->identity, tag.identity, 32);
    bpf_ringbuf_submit(event, 0);
    return -EPERM;
}
static __noinline int session_check(struct dentry *entry, __u32 operation, bool anchor)
{
    struct task_struct *task = (void *)bpf_get_current_task();
    __u32 domain = session_domain(task);
    if (!domain || !operation || !entry) return 0;
    struct session_tag tag = task_session(task, domain);
    struct authorization_key auth_key = { .instance = tag.instance };
    __builtin_memcpy(auth_key.identity, tag.identity, 32);
    struct authorization_value *active = tag.valid ? bpf_map_lookup_elem(&session_active, &auth_key) : NULL;
    __u64 version = active ? active->version : 0;
    // 截止时间包含主机休眠，不能因暂停时钟而延长绝对授权期限。
    bool authorized = active && active->active && active->deadline > bpf_ktime_get_boot_ns();
    __u32 allowed = 0;
    __u64 original_ino = 0;
#pragma clang loop unroll(disable)
    for (int depth = 0; depth < 64; depth++) {
        struct inode *inode = BPF_CORE_READ(entry, d_inode);
        if (!inode) {
            entry = BPF_CORE_READ(entry, d_parent);
            inode = entry ? BPF_CORE_READ(entry, d_inode) : NULL;
        }
        if (!inode || !entry) { session_error(); return session_denied(tag, operation, 5, original_ino, version); }
        struct scope_key scope = { .domain = domain };
        if (BPF_CORE_READ_INTO(&scope.ino, inode, i_ino) || BPF_CORE_READ_INTO(&scope.dev, inode, i_sb, s_dev)
            || BPF_CORE_READ_INTO(&scope.generation, inode, i_generation)) return session_denied(tag, operation, 5, original_ino, version);
        if (!depth) original_ino = scope.ino;
        __u32 *boundary = bpf_map_lookup_elem(&private_scopes, &scope);
        if (authorized) {
            struct grant_key grant = { .authorization = auth_key, .version = version, .ino = scope.ino, .dev = scope.dev, .generation = scope.generation };
            __u32 *mask = bpf_map_lookup_elem(&session_grants, &grant);
            if (mask) allowed |= *mask & 7;
        }
        // 受管目录互不重叠；授权只允许该边界及其内部目录，因此在边界处即可完成判定。
        if (boundary) {
            if (anchor) return session_denied(tag, operation, 6, original_ino, version);
            if (!tag.valid) return session_denied(tag, operation, 1, original_ino, version);
            if (!authorized) return session_denied(tag, operation, 2, original_ino, version);
            return (allowed & operation) == operation ? 0 : session_denied(tag, operation, 3, original_ino, version);
        }
        struct dentry *parent = BPF_CORE_READ(entry, d_parent);
        if (!parent) return session_denied(tag, operation, 5, original_ino, version);
        if (parent == entry) return 0;
        entry = parent;
    }
    return session_denied(tag, operation, 4, original_ino, version);
}
#endif
