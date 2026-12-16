//! 同内核任务映射的有界只读预检，不依赖业务/proc可见性。
use super::file_identity::number;
use super::{FileObjectIdentity, GuardError, ResolvedFilePolicy, bpf_error};
use agentsight_enforcement_protocol::CgroupTarget;
use libbpf_rs::{AsRawLibbpf, Link, MapFlags, ObjectBuilder, libbpf_sys};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, FromRawFd};
use std::ptr::NonNull;

/// 真实内核遍历结果。成功遍历不等于安全准入，仍须核验冻结/异步和已有映射。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MappingPreflight {
    /// 内核迭代结束标记。
    pub complete: bool,
    /// 遍历到的任务数量，包括其他容器。
    pub inspected_tasks: u32,
    /// 属于目标根及后代的任务数量。
    pub target_tasks: u32,
    /// 命中受保护文件的已有不安全映射数。
    pub unsafe_mappings: u32,
    /// 无法读取或达到检查容量的标记。
    pub unknown: bool,
    /// 未冻结目标任务数；不可把并发扫描当无竞态准入。
    pub unfrozen_tasks: u32,
    /// 已有io_uring/AIO上下文，无法排除先前授权请求。
    pub asynchronous_contexts: u32,
}

impl MappingPreflight {
    /// 在部署已保证完整范围冻结、且保持到内核提交期间时，判断映射准入结果。
    pub fn validate(&self) -> Result<(), GuardError> {
        if !self.complete
            || self.unknown
            || self.target_tasks == 0
            || self.inspected_tasks > 16384
            || self.target_tasks > self.inspected_tasks
            || self.unfrozen_tasks > self.target_tasks
        {
            return Err(GuardError::Identity(
                "mapping traversal incomplete or capacity exceeded",
            ));
        }
        if self.unsafe_mappings != 0 {
            return Err(GuardError::InvalidFile(
                "preexisting protected file mapping is unsafe",
            ));
        }
        if self.asynchronous_contexts != 0 {
            return Err(GuardError::InvalidFile(
                "preexisting asynchronous I/O context cannot be admitted",
            ));
        }
        if self.unfrozen_tasks != 0 {
            return Err(GuardError::Identity(
                "target tasks are not frozen; mapping admission would race",
            ));
        }
        Ok(())
    }
}

/// 解析后只检查这些真实文件身份；目录新文件覆盖依靠运行时边界，不靠扫描替代。
pub fn inspect_mapping_preflight(
    target: &CgroupTarget,
    resolved: &ResolvedFilePolicy,
) -> Result<MappingPreflight, GuardError> {
    target.validate()?;
    let files: Vec<_> = resolved.entries.iter().map(|entry| &entry.file).collect();
    let identities = super::inspect_file_objects(&files)?;
    let masks = resolved
        .entries
        .iter()
        .map(|entry| entry.mask)
        .collect::<Vec<_>>();
    inspect(target, &identities, &masks)
}

/// 直接核验显式真实对象，仅用于无需重新解析文件视图的诊断/恢复检查。
pub fn inspect_existing_mappings(
    target: &CgroupTarget,
    files: &[&File],
    masks: &[u32],
) -> Result<MappingPreflight, GuardError> {
    target.validate()?;
    if files.is_empty() {
        return Err(GuardError::InvalidFile("empty mapping inspection set"));
    }
    validate_masks(files.len(), masks)?;
    let identities = super::inspect_file_objects(files)?;
    inspect(target, &identities, masks)
}

fn validate_masks(count: usize, masks: &[u32]) -> Result<(), GuardError> {
    if count != masks.len() || count > 4096 {
        return Err(GuardError::Capacity("mapping identity set"));
    }
    if masks.iter().any(|mask| *mask == 0 || mask & !7 != 0) {
        return Err(GuardError::InvalidFile("invalid mapping protection mask"));
    }
    Ok(())
}

fn inspect(
    target: &CgroupTarget,
    identities: &[FileObjectIdentity],
    masks: &[u32],
) -> Result<MappingPreflight, GuardError> {
    validate_masks(identities.len(), masks)?;
    if target.kernel_boot_id != super::current_boot_id()? {
        return Err(GuardError::Identity(
            "mapping target kernel boot ID mismatch",
        ));
    }
    let mut object = ObjectBuilder::default()
        .open_memory(include_bytes!(concat!(
            env!("OUT_DIR"),
            "/cgroup_preflight.bpf.o"
        )))
        .map_err(bpf_error)?
        .load()
        .map_err(bpf_error)?;
    let root = object
        .map("root")
        .ok_or(GuardError::Identity("preflight scope map absent"))?;
    let mut scope = target.cgroup_id.get().to_ne_bytes().to_vec();
    scope.extend(target.root_level.to_ne_bytes());
    scope.extend(
        match target.hierarchy {
            agentsight_enforcement_protocol::CgroupHierarchy::V1Memory => 0_u32,
            agentsight_enforcement_protocol::CgroupHierarchy::V2Unified => 1,
        }
        .to_ne_bytes(),
    );
    root.update(&0_u32.to_ne_bytes(), &scope, MapFlags::ANY)
        .map_err(bpf_error)?;
    let files = object
        .map("files")
        .ok_or(GuardError::Identity("preflight files map absent"))?;
    for (identity, mask) in identities.iter().zip(masks) {
        let mut key = identity.inode.to_ne_bytes().to_vec();
        key.extend(identity.device.to_ne_bytes());
        key.extend(identity.allocation_generation.to_ne_bytes());
        let previous = files
            .lookup(&key, MapFlags::ANY)
            .map_err(bpf_error)?
            .map_or(0, |bytes| number(&bytes));
        files
            .update(&key, &(previous | mask).to_ne_bytes(), MapFlags::ANY)
            .map_err(bpf_error)?;
    }
    let program = object
        .prog_mut("inspect_target_mappings")
        .ok_or(GuardError::Identity("mapping iterator absent"))?;
    // libbpf-rs 0.23的attach_iter固定map_fd；task迭代必须传空opts而非任意map附着。
    let raw = unsafe {
        libbpf_sys::bpf_program__attach_iter(program.as_libbpf_object().as_ptr(), std::ptr::null())
    };
    let error = unsafe { libbpf_sys::libbpf_get_error(raw.cast()) };
    if error != 0 {
        return Err(GuardError::Bpf(format!(
            "attach task mapping iterator: {error}"
        )));
    }
    let raw = NonNull::new(raw).ok_or(GuardError::Identity("null mapping iterator"))?;
    // SAFETY: 成功libbpf新链接唯一交给Link，此后不操作原指针。
    let link = unsafe { Link::from_ptr(raw) };
    let fd = unsafe { libbpf_sys::bpf_iter_create(link.as_fd().as_raw_fd()) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut reader = unsafe { File::from_raw_fd(fd) };
    let mut data = Vec::new();
    reader.by_ref().take(65537).read_to_end(&mut data)?;
    if !data.is_empty() {
        return Err(GuardError::Identity("unexpected mapping iterator payload"));
    }
    let map = object
        .map("status")
        .ok_or(GuardError::Identity("mapping status map absent"))?;
    let value = map
        .lookup(&0_u32.to_ne_bytes(), MapFlags::ANY)
        .map_err(bpf_error)?
        .ok_or(GuardError::Identity("mapping status absent"))?;
    if value.len() != 32 {
        return Err(GuardError::Identity("mapping status ABI mismatch"));
    }
    Ok(MappingPreflight {
        complete: number(&value[0..4]) == 1,
        inspected_tasks: number(&value[4..8]),
        target_tasks: number(&value[8..12]),
        unsafe_mappings: number(&value[12..16]),
        unknown: number(&value[16..20]) != 0,
        unfrozen_tasks: number(&value[20..24]),
        asynchronous_contexts: number(&value[24..28]),
    })
}

/// 核验当前进程单个VMA helper的实际加载/回调，不证明完整无冻结准入。
///
/// # Errors
/// helper不可用、内核锁获取失败或回调/对象核验不一致时失败。
pub fn probe_vma_reader() -> Result<(), GuardError> {
    let namespace = std::fs::metadata("/proc/self/ns/pid")?;
    use std::os::unix::fs::MetadataExt;
    let address = probe_vma_reader as usize as u64;
    let mut object = ObjectBuilder::default()
        .open_memory(include_bytes!(concat!(
            env!("OUT_DIR"),
            "/vma_read_probe.bpf.o"
        )))
        .map_err(bpf_error)?
        .load()
        .map_err(bpf_error)?;
    let _link = object
        .prog_mut("probe_vma_reader")
        .ok_or(GuardError::Identity("VMA probe absent"))?
        .attach_raw_tracepoint("sys_enter")
        .map_err(bpf_error)?;
    let map = object
        .map("probe_result")
        .ok_or(GuardError::Identity("VMA probe map absent"))?;
    if map.value_size() != 56 || map.key_size() != 4 {
        return Err(GuardError::Identity("VMA probe ABI mismatch"));
    }
    let mut request = vec![0; 56];
    request[0..8].copy_from_slice(&namespace.dev().to_ne_bytes());
    request[8..16].copy_from_slice(&namespace.ino().to_ne_bytes());
    request[16..24].copy_from_slice(&address.to_ne_bytes());
    request[48..52].copy_from_slice(&std::process::id().to_ne_bytes());
    map.update(&0_u32.to_ne_bytes(), &request, MapFlags::ANY)
        .map_err(bpf_error)?;
    // SAFETY: 只触发当前进程的只读probe，不改变目标业务。
    unsafe {
        libc::syscall(libc::SYS_getpgid, 0);
    }
    let reply = map
        .lookup(&0_u32.to_ne_bytes(), MapFlags::ANY)
        .map_err(bpf_error)?
        .ok_or(GuardError::Identity("VMA probe reply absent"))?;
    if reply.len() != 56 {
        return Err(GuardError::Identity("VMA probe reply ABI mismatch"));
    }
    let word = |offset| {
        let mut value = [0; 8];
        value.copy_from_slice(&reply[offset..offset + 8]);
        u64::from_ne_bytes(value)
    };
    if number(&reply[52..56]) != 1 || word(40) != 0 || word(24) > address || word(32) <= address {
        return Err(GuardError::Bpf(format!(
            "VMA helper did not verify current mapping: error={}",
            word(40) as i64
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn safe() -> MappingPreflight {
        MappingPreflight {
            complete: true,
            inspected_tasks: 1,
            target_tasks: 1,
            unsafe_mappings: 0,
            unknown: false,
            unfrozen_tasks: 0,
            asynchronous_contexts: 0,
        }
    }
    #[test]
    fn missing_freeze_or_partial_traversal_is_never_admitted() {
        let mut value = safe();
        value.validate().unwrap();
        value.unfrozen_tasks = 1;
        assert!(value.validate().is_err());
        value = safe();
        value.complete = false;
        assert!(value.validate().is_err());
        value = safe();
        value.unknown = true;
        assert!(value.validate().is_err());
    }
    #[test]
    fn empty_scope_and_inconsistent_counts_fail_closed() {
        let mut value = safe();
        value.target_tasks = 0;
        assert!(value.validate().is_err());
        value = safe();
        value.inspected_tasks = 0;
        assert!(value.validate().is_err());
        value = safe();
        value.inspected_tasks = 16385;
        assert!(value.validate().is_err());
        value = safe();
        value.inspected_tasks = 16384;
        assert!(value.validate().is_ok());
    }
    #[test]
    fn invalid_masks_or_over_budget_sets_fail_before_kernel_loading() {
        for mask in [0, 8, u32::MAX] {
            assert!(validate_masks(1, &[mask]).is_err());
        }
        for mask in 1..=7 {
            assert!(validate_masks(1, &[mask]).is_ok());
        }
        assert!(validate_masks(2, &[1]).is_err());
        assert!(validate_masks(4097, &vec![1; 4097]).is_err());
        assert!(validate_masks(4096, &vec![1; 4096]).is_ok());
    }
    #[test]
    fn unsafe_mapping_and_old_async_context_fail_closed() {
        let mut value = safe();
        value.unsafe_mappings = 1;
        assert!(value.validate().is_err());
        value = safe();
        value.asynchronous_contexts = 1;
        assert!(value.validate().is_err());
    }
}
