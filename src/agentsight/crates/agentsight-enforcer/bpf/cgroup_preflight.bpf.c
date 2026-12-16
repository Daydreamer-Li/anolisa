// SPDX-License-Identifier: GPL-2.0
// 只读迭代同内核任务和映射，不依赖业务PID namespace，也不自行冻结业务。
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
struct scope { __u64 id; __u32 level; __u32 hierarchy; };
struct file_key { __u64 ino; __u32 dev; __u32 generation; };
struct report { __u32 complete; __u32 seen; __u32 matched; __u32 unsafe_maps; __u32 unknown; __u32 unfrozen; __u32 unsafe_async; __u32 pad; };
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries,1); __type(key,__u32); __type(value,struct scope); } root SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(map_flags, BPF_F_NO_PREALLOC); __uint(max_entries,4096); __type(key,struct file_key); __type(value,__u32); } files SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries,1); __type(key,__u32); __type(value,struct report); } status SEC(".maps");
SEC("iter/task")
int inspect_target_mappings(struct bpf_iter__task *ctx)
{
    __u32 zero = 0;
    struct report *out = bpf_map_lookup_elem(&status, &zero);
    struct scope *scope = bpf_map_lookup_elem(&root, &zero);
    if (!out || !scope || !scope->id) return 0;
    // 5.10的task迭代按调用者PID namespace过滤；局部视图不能证明整个目标无危险映射。
    struct task_struct *caller = (void *)bpf_get_current_task();
    struct pid *caller_pid = NULL;
    unsigned int pid_level = 0;
    if (BPF_CORE_READ_INTO(&caller_pid, caller, thread_pid) || !caller_pid
        || BPF_CORE_READ_INTO(&pid_level, caller_pid, level) || pid_level != 0) {
        out->unknown = 1; return 0;
    }
    struct task_struct *task = ctx->task;
    if (!task) { out->complete = 1; return 0; }
    if (++out->seen > 16384) { out->unknown = 1; return 0; }
    struct css_set *set = NULL;
    if (BPF_CORE_READ_INTO(&set, task, cgroups)) { out->unknown = 1; return 0; }
    struct cgroup *cg = NULL;
    if (!set) { out->unknown = 1; return 0; }
    if (scope->hierarchy == 1) {
        if (BPF_CORE_READ_INTO(&cg, set, dfl_cgrp)) { out->unknown = 1; return 0; }
    }
    else {
        __u32 index = bpf_core_enum_value(enum cgroup_subsys_id, memory_cgrp_id);
        struct cgroup_subsys_state *css = NULL;
        if (index >= CGROUP_SUBSYS_COUNT || bpf_probe_read_kernel(&css, sizeof(css), &set->subsys[index]) || !css) {
            out->unknown = 1; return 0;
        }
        if (BPF_CORE_READ_INTO(&cg, css, cgroup)) { out->unknown = 1; return 0; }
    }
    int level = 0;
    if (!cg || BPF_CORE_READ_INTO(&level, cg, level) || level < 0 || scope->level >= 4096) {
        out->unknown = 1; return 0;
    }
    if (scope->level > (__u32)level) return 0;
    __u64 ancestor = 0;
    __u32 offset = __builtin_preserve_field_info(cg->ancestor_ids, 0);
    if (bpf_probe_read_kernel(&ancestor, 8, (char *)cg + offset + (__u64)scope->level * 8)) { out->unknown = 1; return 0; }
    if (ancestor != scope->id) return 0;
    out->matched++;
    unsigned int task_flags = 0;
    if (BPF_CORE_READ_INTO(&task_flags, task, flags)) { out->unknown = 1; return 0; }
    // v2冻结由独立task位和cgroup完成标志表示，不使用v1的PF_FROZEN。
    if (scope->hierarchy == 1) {
        unsigned long cg_flags = 0;
        if (BPF_CORE_READ_INTO(&cg_flags, cg, flags)) { out->unknown = 1; return 0; }
        if (!(cg_flags & (1UL << CGRP_FROZEN)) || !BPF_CORE_READ_BITFIELD_PROBED(task, frozen))
            out->unfrozen++;
    } else if (!(task_flags & 0x00010000)) out->unfrozen++; // Linux PF_FROZEN。
    if (bpf_core_field_exists(task->io_uring)) {
        void *uring = NULL;
        if (BPF_CORE_READ_INTO(&uring, task, io_uring)) { out->unknown = 1; return 0; }
        if (uring) out->unsafe_async++;
    }
    struct mm_struct *mm = NULL;
    if (BPF_CORE_READ_INTO(&mm, task, mm)) { out->unknown = 1; return 0; }
    if (!mm) return 0;
    // 已创建AIO上下文可能保存预先授权的请求，不能只靠普通文件hooks承诺覆盖。
    void *aio = NULL;
    if (BPF_CORE_READ_INTO(&aio, mm, ioctx_table)) { out->unknown = 1; return 0; }
    if (aio) out->unsafe_async++;
    struct vm_area_struct *vma = NULL;
    if (BPF_CORE_READ_INTO(&vma, mm, mmap)) { out->unknown = 1; return 0; }
#pragma clang loop unroll(disable)
    // 旧5.10 verifier对长跳转链有限制；超限报告未知，不跳过剩余映射。
    for (int depth = 0; depth < 256; depth++) {
        if (!vma) return 0;
        struct file *file = NULL;
        if (BPF_CORE_READ_INTO(&file, vma, vm_file)) { out->unknown = 1; return 0; }
        if (file) {
            struct inode *inode = NULL;
            if (BPF_CORE_READ_INTO(&inode, file, f_inode)) { out->unknown = 1; return 0; }
            struct file_key key = {};
            if (!inode || BPF_CORE_READ_INTO(&key.ino, inode, i_ino)
                || BPF_CORE_READ_INTO(&key.dev, inode, i_sb, s_dev)
                || BPF_CORE_READ_INTO(&key.generation, inode, i_generation)) { out->unknown = 2; return 0; }
            __u32 *mask = bpf_map_lookup_elem(&files, &key);
            __u64 flags = 0;
            if (BPF_CORE_READ_INTO(&flags, vma, vm_flags)) { out->unknown = 1; return 0; }
            if (mask && ((*mask & 1) || ((*mask & 2) && (flags & 1UL << 3) && (flags & 1UL << 1)))) out->unsafe_maps++;
        }
        struct vm_area_struct *next = NULL;
        if (BPF_CORE_READ_INTO(&next, vma, vm_next)) { out->unknown = 1; return 0; }
        vma = next;
    }
    if (vma) out->unknown = 4;
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
