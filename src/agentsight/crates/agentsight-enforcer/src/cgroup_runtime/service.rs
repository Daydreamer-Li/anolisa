//! 私有 cgroup 控制服务，严格可信 UID 授权；不因控制连接断开撤销有效策略。

use std::fs;
use std::io::BufReader;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::{CgroupProvider, CgroupRuntime, failure};
use agentsight_enforcement_protocol::{
    Command, PROTOCOL_VERSION, Request, Response, ResponseBody, read_frame, write_frame,
};

/// 私有控制监听器与长期执行核心。部署侧必须保证独立对象持有者的生命周期。
pub struct CgroupControlService<P> {
    listener: UnixListener,
    path: PathBuf,
    runtime: CgroupRuntime<P>,
    trusted_uid: u32,
    socket_identity: (u64, u64),
}

impl<P: CgroupProvider> CgroupControlService<P> {
    /// 不替换已有Socket或任意文件；目录必须已由可信部署侧准备。
    pub fn bind(path: &Path, runtime: CgroupRuntime<P>, trusted_uid: u32) -> std::io::Result<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| std::io::Error::other("socket parent required"))?;
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir()
            || metadata.mode() & 0o022 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(std::io::Error::other(
                "private trusted socket directory required",
            ));
        }
        if fs::symlink_metadata(path).is_ok() {
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
        listener.set_nonblocking(true)?;
        let socket_metadata = fs::symlink_metadata(path)?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            runtime,
            trusted_uid,
            socket_identity: (socket_metadata.dev(), socket_metadata.ino()),
        })
    }

    /// 接受有界控制请求；停止只撤掉控制入口，不执行 detach 或清场。
    ///
    /// 内核保活和对象持有必须由已核验的独立引用提供，不靠服务正常析构假定安全。
    pub fn serve_until(&mut self, stop: &AtomicBool) -> std::io::Result<()> {
        while !stop.load(Ordering::Acquire) {
            self.runtime.refresh_audit();
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                    if let Err(error) = self.connection(&mut stream) {
                        log::warn!("cgroup control request failed: {error}");
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(error) if matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// 执行核心不随着一次控制监听停止而销毁，可在相同拥有者内重新提供监听。
    pub fn runtime_mut(&mut self) -> &mut CgroupRuntime<P> {
        &mut self.runtime
    }

    fn connection(
        &mut self,
        stream: &mut UnixStream,
    ) -> Result<(), agentsight_enforcement_protocol::ProtocolError> {
        let mut request_id = uuid::Uuid::nil();
        let result = if !authorized(stream, self.trusted_uid)? {
            Err(failure(
                "unauthorized",
                "peer is not the configured trusted caller",
            ))
        } else {
            match read_frame::<_, Request>(&mut BufReader::new(&*stream)) {
                Ok(Some(request)) => {
                    request_id = request.request_id;
                    match request.command {
                        _ if request.protocol_version != PROTOCOL_VERSION => Err(failure(
                            "unsupported_protocol",
                            "outer protocol version mismatch",
                        )),
                        Command::Cgroup(request) => {
                            self.runtime.dispatch(request).map(ResponseBody::Cgroup)
                        }
                        _ => Err(failure(
                            "unsupported_command",
                            "cgroup service does not accept PID commands",
                        )),
                    }
                }
                Ok(None) => return Ok(()),
                Err(error) => Err(failure("invalid_frame", error.to_string())),
            }
        };
        write_frame(
            stream,
            &Response {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                result,
            },
        )
    }
}

impl<P> Drop for CgroupControlService<P> {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.file_type().is_socket()
                && (metadata.dev(), metadata.ino()) == self.socket_identity
        }) && let Err(error) = fs::remove_file(&self.path)
        {
            log::warn!("remove cgroup control socket: {error}");
        }
    }
}

fn authorized(stream: &UnixStream, uid: u32) -> std::io::Result<bool> {
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: 有效Socket FD和完整ucred输出空间；跨PIDnamespace可能返回PID0，不用它鉴权。
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut length,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of::<libc::ucred>() {
        return Err(std::io::Error::other("peer credential size mismatch"));
    }
    Ok(unsafe { credentials.assume_init() }.uid == uid)
}
