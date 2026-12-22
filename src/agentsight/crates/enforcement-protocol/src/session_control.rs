//! 候选会话控制契约；复用 cgroup UDS，不把身份载体或普通文件调用称为完整隔离。

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{CgroupControlError, CgroupCoverageMode};

/// 与 AW 联调的候选线程表格式，不兼容旧 Slot 载体。
pub const SESSION_CARRIER_ABI: u32 = 2;
/// 每实例载体行数；冲突拒绝执行，不覆盖其他线程。
pub const SESSION_CARRIER_ROWS: u32 = 1024;
/// 每行字节数，内核和写入者必须使用相同布局。
pub const SESSION_CARRIER_STRIDE: u32 = 64;
/// 一个执行核心的实例上限。
pub const MAX_SESSION_INSTANCES: usize = 64;
/// 包含撤销/失败记录，不能驱逐活动授权腾出空间。
pub const MAX_SESSION_RECORDS: usize = 256;
/// 每实例授权记录上限。
pub const MAX_INSTANCE_SESSIONS: usize = 64;
/// 会话请求元数据累计上限。
pub const MAX_SESSION_METADATA: usize = 512 * 1024;

/// 由可信派发方提供的原始身份；不得在恢复旧任务时替换代次。
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionIdentity {
    /// 原业务渠道，不使用适配器固定渠道代替。
    pub channel: String,
    /// 业务会话 ID。
    pub session_id: String,
    /// 同名重建时变化的授权代次。
    pub session_epoch: String,
}
impl SessionIdentity {
    /// 校验候选编码范围，不截断任何身份分量。
    pub fn validate(&self) -> Result<(), CgroupControlError> {
        for (text, limit) in [
            (&self.channel, 128),
            (&self.session_id, 256),
            (&self.session_epoch, 128),
        ] {
            if text.trim().is_empty() || text.len() > limit || text.chars().any(char::is_control) {
                return Err(invalid("bounded nonblank session identity required"));
            }
        }
        Ok(())
    }
    /// 长度前缀区分分量边界；双方独立计算同一个 SHA-256。
    pub fn digest(&self) -> Result<[u8; 32], CgroupControlError> {
        self.validate()?;
        let mut hash = Sha256::new();
        hash.update(b"agentsight/session-carrier/v2\0");
        for text in [&self.channel, &self.session_id, &self.session_epoch] {
            hash.update((text.len() as u32).to_be_bytes());
            hash.update(text.as_bytes());
        }
        Ok(hash.finalize().into())
    }
}

/// 明确授予某个真实目录范围的操作，和旧 protections=true 的禁止语义分开。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionFileGrant {
    /// 可信实例业务视图中的目录；不跟随符号链接或跨挂载。
    pub path: String,
    /// read=1、write/create=2、delete/rename=4；不能包含其他位。
    pub permissions: u32,
}

/// 单会话独立更新；容器 Binding 不参与会话 CAS。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPolicyRequest {
    /// Sight 签发、已核验的 Runtime 实例句柄。
    pub instance_id: Uuid,
    /// 可信沙箱分配批次，必须和实例登记一致。
    pub assignment_epoch: String,
    /// 原始派发身份。
    pub identity: SessionIdentity,
    /// 同一身份的稳定授权 ID，不跨实例/身份复用。
    pub authorization_id: Uuid,
    /// 首次 0，更新使用最后查询到的版本。
    pub expected_version: u64,
    /// 单调递增的安全版本，不使用任意 policy_revision 字符串比较。
    pub security_version: u64,
    /// Unix 毫秒绝对期限；执行端换算后独立判定，不因重试续期。
    pub valid_until_ms: u64,
    /// 当前只接受显式 file_syscalls；不自动降级 full。
    pub coverage_mode: CgroupCoverageMode,
    /// 授权范围。空集合表示该会话没有任何受管目录权限。
    pub grants: Vec<SessionFileGrant>,
    /// 完整请求内容的规范摘要，由发送者和接收者独立核对。
    pub rules_digest: String,
}
impl SessionPolicyRequest {
    /// 摘要不含 CAS 前置版本和摘要字段；重试不能偷偷更改授权期限。
    pub fn canonical_digest(&self) -> Result<String, CgroupControlError> {
        let value = (
            &self.instance_id,
            &self.assignment_epoch,
            &self.identity,
            &self.authorization_id,
            self.security_version,
            self.valid_until_ms,
            self.coverage_mode,
            &self.grants,
        );
        let bytes =
            serde_json::to_vec(&value).map_err(|_| invalid("session serialization failed"))?;
        Ok(format!("sha256:{:x}", Sha256::digest(bytes)))
    }
    /// 仅校验类型与内容，不代表真实对象和内核执行已就绪。
    pub fn validate(&self) -> Result<(), CgroupControlError> {
        ids(&[self.instance_id, self.authorization_id])?;
        self.identity.validate()?;
        text(&self.assignment_epoch)?;
        if self.security_version == 0
            || self.security_version <= self.expected_version
            || self.valid_until_ms == 0
            || self.coverage_mode != CgroupCoverageMode::FileSyscalls
            || self.grants.len() > 64
        {
            return Err(invalid(
                "explicit file_syscalls, deadline and increasing version required",
            ));
        }
        for grant in &self.grants {
            if grant.path == "/"
                || !grant.path.starts_with('/')
                || grant.path.len() > 4096
                || grant.path.chars().any(char::is_control)
                || grant
                    .path
                    .split('/')
                    .skip(1)
                    .any(|part| part.is_empty() || matches!(part, "." | ".."))
                || grant.permissions == 0
                || grant.permissions & !7 != 0
            {
                return Err(invalid(
                    "normalized non-root directory and operation mask required",
                ));
            }
        }
        if self.rules_digest != self.canonical_digest()? {
            return Err(invalid("session rules digest mismatch"));
        }
        Ok(())
    }
}

/// 候选新操作，不改已有 PID/cgroup 操作的载荷和默认值。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "command",
    content = "params",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum SessionOperation {
    /// 查询真实可用能力；默认全关闭。
    GetCapabilities,
    /// 只引用可信对象库中的实例键，不能提交 PID 或任意宿主路径。
    RegisterInstance {
        /// 对象库中的容器登记。
        registration_id: Uuid,
        /// 由可信启动器配置的实例对象键。
        instance_key: Uuid,
    },
    /// 安装或完整替换单会话授权。
    Apply(SessionPolicyRequest),
    /// 有界拒绝审计分页，不表示全部允许操作或永久历史。
    GetAudit {
        /// 首次 0，随后使用回执的续读游标。
        after_sequence: u64,
        /// 每页 1..64 个事件。
        limit: u32,
    },
    /// 查询真实状态，包含失败和撤销记录。
    Get {
        /// 稳定授权 ID。
        authorization_id: Uuid,
    },
    /// 有界返回实例的全部会话状态，不静默截断。
    List {
        /// 实例句柄。
        instance_id: Uuid,
    },
    /// 失效后仍保留身份，不退回无会话基线。
    Revoke {
        /// 实例句柄。
        instance_id: Uuid,
        /// 稳定授权 ID。
        authorization_id: Uuid,
        /// 必须匹配最后确认的版本。
        expected_version: u64,
    },
}
impl SessionOperation {
    /// 普通控制端不能以裸 PID、FD 数字或未知字段冒充可信实例。
    pub fn validate(&self) -> Result<(), CgroupControlError> {
        match self {
            Self::GetCapabilities => Ok(()),
            Self::GetAudit { limit, .. } => {
                if !(1..=64).contains(limit) {
                    return Err(invalid("session audit limit must be 1..64"));
                }
                Ok(())
            }
            Self::RegisterInstance {
                registration_id,
                instance_key,
            } => ids(&[*registration_id, *instance_key]),
            Self::Apply(request) => request.validate(),
            Self::Get { authorization_id } => ids(&[*authorization_id]),
            Self::List { instance_id } => ids(&[*instance_id]),
            Self::Revoke {
                instance_id,
                authorization_id,
                expected_version,
            } => {
                ids(&[*instance_id, *authorization_id])?;
                if *expected_version == 0 {
                    return Err(invalid("committed session version required"));
                }
                Ok(())
            }
        }
    }
}

/// 执行能力不等于候选协议已经被 AW/SecCore 接入。
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCapabilities {
    /// 线程载体的候选格式。
    pub carrier_abi: u32,
    /// 直接会话身份判权链路是否可用。
    pub file_syscalls: bool,
    /// Shell 首次 I/O 前的可信继承是否可用。
    pub shell_inheritance: bool,
    /// 必须通过真实交付和执行验证的缺口。
    pub gaps: Vec<String>,
}

/// 明确区分准备、执行、失效和未知覆盖。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionPolicyState {
    /// 规则存在且实例和载体已核验。
    Enforced,
    /// 更新失败已使旧权限失效，不能继续使用旧宽权限。
    Blocked,
    /// 显式撤权终态。
    Revoked,
    /// 执行端期限已到。
    Expired,
    /// 实例或覆盖条件不满足。
    Degraded,
}

/// 单会话回执；基线和其他会话不随该状态变化。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPolicyStatus {
    /// 完整不可变请求，用于跨组件核对身份、版本、摘要、期限和模式。
    pub request: SessionPolicyRequest,
    /// 执行端固定截止时间，不在重试时延长。
    pub deadline_ns: String,
    /// 最新真实阶段。
    pub state: SessionPolicyState,
    /// 规则已提交，不代表载体交付或覆盖完整。
    pub policy_committed: bool,
    /// 所需实例/载体及普通文件执行条件成立。
    pub coverage_ready: bool,
    /// 未验证或不支持的入口。
    pub gaps: Vec<String>,
}

/// Sight 签发的实例句柄；对象键不是调用者自报的内核身份。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionInstanceStatus {
    /// Sight 实例 ID。
    pub instance_id: Uuid,
    /// 父容器登记。
    pub registration_id: Uuid,
    /// 可信对象键。
    pub instance_key: Uuid,
    /// 沙箱领取批次。
    pub assignment_epoch: String,
    /// 内核实例核验及载体交付是否完成。
    pub coverage_ready: bool,
    /// 候选线程表格式。
    pub carrier_abi: u32,
}

/// 一次真实拒绝，身份未知时保留未知，不从最新策略补造授权。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionAuditEvent {
    /// 持有者生命期内递增序号。
    pub sequence: u64,
    /// 已核验的实例；未知时为空。
    pub instance_id: Option<Uuid>,
    /// 对应稳定授权；未安装的身份没有授权 ID。
    pub authorization_id: Option<Uuid>,
    /// 原始业务身份；缺少可靠关联时为空。
    pub identity: Option<SessionIdentity>,
    /// 内核读到的完整身份摘要。
    pub identity_digest: [u8; 32],
    /// 拒绝时版本，不用最新版本替换。
    pub security_version: u64,
    /// BPF 单调纳秒，字符串避免数值精度损失。
    pub timestamp_ns: String,
    /// 初始 namespace PID，不作为调用者鉴权。
    pub kernel_pid: u32,
    /// 初始 namespace TID。
    pub kernel_tid: u32,
    /// 被拒绝的操作位。
    pub operation: u32,
    /// 1缺身份、2失效、3无权限、4深度、5读取失败、6边界移动。
    pub reason: u32,
    /// 0未知、1直接标记、2继承。
    pub source: u32,
}

/// 会话审计有界分页；覆盖缺口与执行状态分开。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionAuditPage {
    /// 当前页真实拒绝。
    pub events: Vec<SessionAuditEvent>,
    /// 下次续读位置，空页保持原游标。
    pub next_sequence: u64,
    /// 最近缓存最早序号。
    pub oldest_sequence: u64,
    /// 游标落在已淘汰的历史前。
    pub history_lost: bool,
    /// 内核身份、继承或 ring 丢失计数；不只是审计丢失。
    pub kernel_errors: u64,
    /// 格式或读取失败计数。
    pub read_errors: u64,
    /// 当前有界通道正常，不承诺永久或无丢失历史。
    pub audit_ready: bool,
}

/// 新操作的独立返回类型，不扩展旧 BindingStatus 的必填字段。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "response", content = "data", rename_all = "snake_case")]
pub enum SessionResponse {
    /// 实际执行能力。
    Capabilities(SessionCapabilities),
    /// 实例登记不等于会话授权。
    Instance(SessionInstanceStatus),
    /// 单会话状态。
    Policy(SessionPolicyStatus),
    /// 实例内的完整状态列表。
    Policies(Vec<SessionPolicyStatus>),
    /// 有界拒绝审计页。
    Audit(SessionAuditPage),
}

fn ids(values: &[Uuid]) -> Result<(), CgroupControlError> {
    if values.iter().any(Uuid::is_nil) {
        Err(invalid("nonzero identity required"))
    } else {
        Ok(())
    }
}
fn text(value: &str) -> Result<(), CgroupControlError> {
    if value.trim().is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        Err(invalid("bounded assignment epoch required"))
    } else {
        Ok(())
    }
}
fn invalid(message: &str) -> CgroupControlError {
    CgroupControlError::InvalidRequest(message.into())
}
