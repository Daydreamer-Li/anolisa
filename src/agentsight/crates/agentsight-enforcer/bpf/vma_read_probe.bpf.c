// SPDX-License-Identifier: GPL-2.0
// 只核验当前测试进程的单个VMA读取能力，不把helper可加载当完整准入。
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
struct sight_vma_probe { __u64 ns_dev; __u64 ns_ino; __u64 address; __u64 start; __u64 end; __s64 error; __u32 pid; __u32 done; };
struct found { __u64 start; __u64 end; };
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct sight_vma_probe); } probe_result SEC(".maps");
static long (*find_vma_helper)(struct task_struct *, __u64, void *, void *, __u64) = (void *)180;
static long capture(struct task_struct *task, struct vm_area_struct *vma, struct found *found)
{
    if (BPF_CORE_READ_INTO(&found->start, vma, vm_start) || BPF_CORE_READ_INTO(&found->end, vma, vm_end)) {
        found->start = 0; found->end = 0;
    }
    return 0;
}
SEC("raw_tp/sys_enter")
int probe_vma_reader(struct bpf_raw_tracepoint_args *ctx)
{
    __u32 zero = 0;
    struct sight_vma_probe *out = bpf_map_lookup_elem(&probe_result, &zero);
    if (!out || out->done || !out->pid) return 0;
    struct bpf_pidns_info info = {};
    if (bpf_get_ns_current_pid_tgid(out->ns_dev, out->ns_ino, &info, sizeof(info)) || info.tgid != out->pid) return 0;
    struct found found = {};
    struct task_struct *task = (void *)bpf_get_current_task();
    out->error = find_vma_helper(task, out->address, capture, &found, 0);
    out->start = found.start; out->end = found.end; out->done = 1;
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
