//! 候选启动交接只使用私有配置和启动器预先交付的连接，不新增公开监听入口。
use super::{NativeSessionKernel, SessionInstanceProof, kernel_error};
use crate::cgroup_object_channel::CgroupObjectChannel;
use crate::session_control::{SessionKernel, failure};
use agentsight_enforcement_protocol::{RemoteError, SESSION_CARRIER_ABI, SessionInstanceStatus};
use serde::Deserialize;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::time::Duration;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Deployment {
    instances: Vec<SessionInstanceProof>,
    bootstrap_uid: u32,
}

/// 接收者须核对实例、namespace 和 Map 对象后确认，不以连接成功代替交付。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acknowledgement {
    registration_id: Uuid,
    carrier_abi: u32,
    map_id: u32,
}

impl NativeSessionKernel {
    /// 显式候选启动入口；缺省完全不创建 Session 执行面。
    ///
    /// 配置必须由持有者本人拥有且私有；bootstrap FD 由可信启动器交付，不能来自普通 UDS 请求。
    pub fn from_deployment_env() -> Result<Option<Self>, RemoteError> {
        let config = std::env::var_os("AGENTSIGHT_SESSION_CONFIG");
        let fd = std::env::var_os("AGENTSIGHT_SESSION_BOOTSTRAP_FD");
        if config.is_none() && fd.is_none() {
            return Ok(None);
        }
        let config = config.ok_or_else(|| {
            failure(
                "invalid_request",
                "session bootstrap requires private instance configuration",
            )
        })?;
        let fd: i32 = fd
            .and_then(|value| value.into_string().ok())
            .and_then(|value| value.parse().ok())
            .filter(|fd| *fd >= 4)
            .ok_or_else(|| failure("invalid_request", "dedicated bootstrap FD >=4 required"))?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(config)
            .map_err(kernel_error)?;
        let metadata = file.metadata().map_err(kernel_error)?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
            || metadata.len() > 131072
        {
            return Err(failure(
                "unauthorized",
                "private owned session configuration <=128KiB required",
            ));
        }
        let mut bytes = Vec::new();
        file.by_ref()
            .take(131073)
            .read_to_end(&mut bytes)
            .map_err(kernel_error)?;
        if bytes.len() > 131072 {
            return Err(failure(
                "capacity_exceeded",
                "session configuration grew beyond limit",
            ));
        }
        let deployment: Deployment = serde_json::from_slice(&bytes).map_err(kernel_error)?;
        if deployment.instances.is_empty() {
            return Err(failure(
                "invalid_request",
                "session configuration has no instances",
            ));
        }
        // SAFETY: 环境只代表启动器专门委托的 FD；先验证并设置 CLOEXEC，再唯一接管。
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return Err(kernel_error(std::io::Error::last_os_error()));
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(kernel_error(std::io::Error::last_os_error()));
        }
        let channel = CgroupObjectChannel::from_connected(
            unsafe { OwnedFd::from_raw_fd(fd) },
            deployment.bootstrap_uid,
        )
        .map_err(kernel_error)?;
        channel
            .set_timeout(Duration::from_secs(1))
            .map_err(kernel_error)?;
        let mut kernel = Self::load(deployment.instances)?;
        kernel.bootstrap = Some(channel);
        Ok(Some(kernel))
    }

    pub(super) fn complete_registration(
        &mut self,
        id: Uuid,
    ) -> Result<SessionInstanceStatus, RemoteError> {
        let delegated = self
            .instances
            .get(&id)
            .ok_or_else(|| failure("not_found", "unknown instance"))?
            .delegated;
        if !delegated && let Some(channel) = &self.bootstrap {
            self.delegate(id, channel)?;
            let (bytes, descriptors) = channel.receive_packet().map_err(kernel_error)?;
            if !descriptors.is_empty() {
                return Err(failure(
                    "invalid_request",
                    "carrier acknowledgement must not include descriptors",
                ));
            }
            let ack: Acknowledgement = serde_json::from_slice(&bytes).map_err(kernel_error)?;
            if ack.registration_id != id || ack.carrier_abi != SESSION_CARRIER_ABI {
                return Err(failure(
                    "registration_conflict",
                    "carrier acknowledgement instance or ABI mismatch",
                ));
            }
            self.confirm_delegation(id, ack.map_id)?;
        }
        let mut status = self
            .instances
            .get(&id)
            .ok_or_else(|| failure("not_found", "unknown instance"))?
            .status
            .clone();
        status.coverage_ready = self.instance_ready(id);
        Ok(status)
    }
}
