//! 不依赖 BPF 的候选会话生命周期测试；测试替身不能作为执行验收。
use agentsight_enforcement_protocol::*;
use agentsight_enforcer::session_control::{SessionController, SessionKernel};
use std::collections::HashSet;
use uuid::Uuid;

#[derive(Default)]
struct Kernel {
    ready: bool,
    now: u64,
    invalidated: HashSet<Uuid>,
    installs: usize,
    fail_install: bool,
    fail_invalidate: bool,
}
fn err(code: &str) -> RemoteError {
    RemoteError {
        code: code.into(),
        message: "synthetic failure".into(),
    }
}
impl SessionKernel for Kernel {
    fn capabilities(&self) -> SessionCapabilities {
        SessionCapabilities::default()
    }
    fn register(
        &mut self,
        registration_id: Uuid,
        key: Uuid,
    ) -> Result<SessionInstanceStatus, RemoteError> {
        Ok(SessionInstanceStatus {
            instance_id: Uuid::new_v4(),
            registration_id,
            instance_key: key,
            assignment_epoch: "claim-1".into(),
            coverage_ready: self.ready,
            carrier_abi: SESSION_CARRIER_ABI,
        })
    }
    fn instance_ready(&self, _id: Uuid) -> bool {
        self.ready
    }
    fn invalidate(&mut self, request: &SessionPolicyRequest) -> Result<(), RemoteError> {
        if self.fail_invalidate {
            return Err(err("internal_error"));
        }
        self.invalidated.insert(request.authorization_id);
        Ok(())
    }
    fn install(
        &mut self,
        request: &SessionPolicyRequest,
        _deadline: u64,
    ) -> Result<(), RemoteError> {
        assert!(
            self.invalidated.contains(&request.authorization_id),
            "旧权限必须先失效"
        );
        if self.fail_install {
            return Err(err("unsupported_policy"));
        }
        self.installs += 1;
        self.invalidated.remove(&request.authorization_id);
        Ok(())
    }
    fn monotonic_ns(&self) -> Result<u64, RemoteError> {
        Ok(self.now)
    }
    fn deadline_ns(&self, until: u64) -> Result<u64, RemoteError> {
        if until <= self.now {
            return Err(err("invalid_request"));
        }
        Ok(until)
    }
}
fn setup() -> (SessionController<Kernel>, SessionInstanceStatus) {
    let mut controller = SessionController::new(Kernel {
        ready: true,
        ..Default::default()
    });
    let result = controller
        .dispatch(SessionOperation::RegisterInstance {
            registration_id: Uuid::new_v4(),
            instance_key: Uuid::new_v4(),
        })
        .unwrap();
    let SessionResponse::Instance(instance) = result else {
        panic!("instance expected");
    };
    (controller, instance)
}
fn request(instance: &SessionInstanceStatus, name: &str) -> SessionPolicyRequest {
    let mut request = SessionPolicyRequest {
        instance_id: instance.instance_id,
        assignment_epoch: instance.assignment_epoch.clone(),
        identity: SessionIdentity {
            channel: "api".into(),
            session_id: name.into(),
            session_epoch: "epoch-1".into(),
        },
        authorization_id: Uuid::new_v4(),
        expected_version: 0,
        security_version: 1,
        valid_until_ms: 100,
        coverage_mode: CgroupCoverageMode::FileSyscalls,
        grants: vec![SessionFileGrant {
            path: format!("/private/{name}"),
            permissions: 3,
        }],
        rules_digest: String::new(),
    };
    seal(&mut request);
    request
}
fn seal(request: &mut SessionPolicyRequest) {
    request.rules_digest = request.canonical_digest().unwrap();
}
fn apply(
    controller: &mut SessionController<Kernel>,
    request: &SessionPolicyRequest,
) -> Result<SessionPolicyStatus, RemoteError> {
    let SessionResponse::Policy(status) =
        controller.dispatch(SessionOperation::Apply(request.clone()))?
    else {
        panic!("policy expected");
    };
    Ok(status)
}
fn get(controller: &mut SessionController<Kernel>, id: Uuid) -> SessionPolicyStatus {
    let SessionResponse::Policy(status) = controller
        .dispatch(SessionOperation::Get {
            authorization_id: id,
        })
        .unwrap()
    else {
        panic!("policy expected");
    };
    status
}

#[test]
fn idempotent_apply_keeps_fixed_deadline_and_install_count() {
    let (mut controller, instance) = setup();
    let req = request(&instance, "a");
    let first = apply(&mut controller, &req).unwrap();
    assert!(first.coverage_ready);
    controller.kernel_mut().now = 50;
    let retry = apply(&mut controller, &req).unwrap();
    assert_eq!(first.deadline_ns, retry.deadline_ns);
    assert_eq!(controller.kernel().installs, 1);
}
#[test]
fn independent_sessions_keep_each_others_authorization() {
    let (mut controller, instance) = setup();
    let a = request(&instance, "a");
    let b = request(&instance, "b");
    apply(&mut controller, &a).unwrap();
    apply(&mut controller, &b).unwrap();
    controller
        .dispatch(SessionOperation::Revoke {
            instance_id: instance.instance_id,
            authorization_id: b.authorization_id,
            expected_version: 1,
        })
        .unwrap();
    assert_eq!(
        get(&mut controller, a.authorization_id).state,
        SessionPolicyState::Enforced
    );
    assert_eq!(
        get(&mut controller, b.authorization_id).state,
        SessionPolicyState::Revoked
    );
}
#[test]
fn tightening_failure_blocks_only_the_affected_session() {
    let (mut controller, instance) = setup();
    let mut a = request(&instance, "a");
    let b = request(&instance, "b");
    apply(&mut controller, &a).unwrap();
    apply(&mut controller, &b).unwrap();
    a.expected_version = 1;
    a.security_version = 2;
    a.grants.clear();
    seal(&mut a);
    controller.kernel_mut().fail_install = true;
    assert_eq!(
        apply(&mut controller, &a).unwrap_err().code,
        "unsupported_policy"
    );
    let status = get(&mut controller, a.authorization_id);
    assert_eq!(status.state, SessionPolicyState::Blocked);
    assert!(!status.policy_committed && !status.coverage_ready);
    assert!(
        controller
            .kernel()
            .invalidated
            .contains(&a.authorization_id)
    );
    assert_eq!(
        get(&mut controller, b.authorization_id).state,
        SessionPolicyState::Enforced
    );
    assert_eq!(
        get(&mut controller, a.authorization_id)
            .request
            .security_version,
        2
    );
}
#[test]
fn stale_update_and_late_revoke_do_not_touch_latest_version() {
    let (mut controller, instance) = setup();
    let original = request(&instance, "a");
    apply(&mut controller, &original).unwrap();
    let mut updated = original.clone();
    updated.expected_version = 1;
    updated.security_version = 2;
    seal(&mut updated);
    apply(&mut controller, &updated).unwrap();
    assert_eq!(
        apply(&mut controller, &original).unwrap_err().code,
        "generation_conflict"
    );
    assert_eq!(
        controller
            .dispatch(SessionOperation::Revoke {
                instance_id: instance.instance_id,
                authorization_id: original.authorization_id,
                expected_version: 1
            })
            .unwrap_err()
            .code,
        "generation_conflict"
    );
    assert_eq!(
        get(&mut controller, original.authorization_id)
            .request
            .security_version,
        2
    );
}
#[test]
fn revoked_replay_does_not_resurrect_old_tasks() {
    let (mut controller, instance) = setup();
    let req = request(&instance, "a");
    apply(&mut controller, &req).unwrap();
    let revoke = SessionOperation::Revoke {
        instance_id: instance.instance_id,
        authorization_id: req.authorization_id,
        expected_version: 1,
    };
    controller.dispatch(revoke.clone()).unwrap();
    controller.dispatch(revoke).unwrap();
    assert_eq!(
        apply(&mut controller, &req).unwrap_err().code,
        "binding_conflict"
    );
    let mut next = req;
    next.expected_version = 1;
    next.security_version = 2;
    seal(&mut next);
    assert_eq!(
        apply(&mut controller, &next).unwrap_err().code,
        "binding_conflict"
    );
    assert_eq!(
        get(&mut controller, next.authorization_id).state,
        SessionPolicyState::Revoked
    );
}
#[test]
fn expiry_keeps_identity_and_never_extends_on_replay() {
    let (mut controller, instance) = setup();
    let req = request(&instance, "a");
    apply(&mut controller, &req).unwrap();
    controller.kernel_mut().now = 100;
    let status = apply(&mut controller, &req).unwrap();
    assert_eq!(status.state, SessionPolicyState::Expired);
    assert!(!status.coverage_ready);
    assert_eq!(status.deadline_ns, "100");
}
#[test]
fn new_epoch_never_reuses_old_authorization_id() {
    let (mut controller, instance) = setup();
    let old = request(&instance, "a");
    apply(&mut controller, &old).unwrap();
    let mut next = old.clone();
    next.expected_version = 1;
    next.security_version = 2;
    next.identity.session_epoch = "epoch-2".into();
    seal(&mut next);
    assert_eq!(
        apply(&mut controller, &next).unwrap_err().code,
        "binding_conflict"
    );
    next.authorization_id = Uuid::new_v4();
    next.expected_version = 0;
    seal(&mut next);
    assert!(apply(&mut controller, &next).unwrap().coverage_ready);
    assert_eq!(
        get(&mut controller, old.authorization_id)
            .request
            .identity
            .session_epoch,
        "epoch-1"
    );
}
#[test]
fn instance_or_assignment_mismatch_is_rejected_before_mutation() {
    let (mut controller, instance) = setup();
    let mut req = request(&instance, "a");
    req.assignment_epoch = "claim-old".into();
    seal(&mut req);
    assert_eq!(
        apply(&mut controller, &req).unwrap_err().code,
        "registration_conflict"
    );
    assert!(controller.kernel().invalidated.is_empty());
    req.instance_id = Uuid::new_v4();
    seal(&mut req);
    assert_eq!(apply(&mut controller, &req).unwrap_err().code, "not_found");
}
#[test]
fn undelegated_or_unverified_instance_cannot_become_ready() {
    let (mut controller, instance) = setup();
    let req = request(&instance, "a");
    controller.kernel_mut().ready = false;
    assert_eq!(
        apply(&mut controller, &req).unwrap_err().code,
        "unsupported_environment"
    );
    controller.kernel_mut().ready = true;
    apply(&mut controller, &req).unwrap();
    controller.kernel_mut().ready = false;
    let status = get(&mut controller, req.authorization_id);
    assert_eq!(status.state, SessionPolicyState::Degraded);
    assert!(!status.coverage_ready);
}
#[test]
fn conflicting_digest_and_unknown_wire_fields_are_rejected() {
    let (mut controller, instance) = setup();
    let mut req = request(&instance, "a");
    req.grants[0].permissions = 7;
    assert_eq!(
        apply(&mut controller, &req).unwrap_err().code,
        "invalid_request"
    );
    let mut value = serde_json::to_value(SessionOperation::Apply(req)).unwrap();
    value["params"]["root_pid"] = 123.into();
    assert!(serde_json::from_value::<SessionOperation>(value).is_err());
}
#[test]
fn full_is_not_silently_downgraded() {
    let (mut controller, instance) = setup();
    let mut req = request(&instance, "a");
    req.coverage_mode = CgroupCoverageMode::Full;
    seal(&mut req);
    assert_eq!(
        apply(&mut controller, &req).unwrap_err().code,
        "invalid_request"
    );
    assert_eq!(controller.kernel().installs, 0);
}
#[test]
fn bounded_records_never_evict_live_authorizations() {
    let (mut controller, instance) = setup();
    for index in 0..MAX_INSTANCE_SESSIONS {
        apply(&mut controller, &request(&instance, &format!("a{index}"))).unwrap();
    }
    assert_eq!(
        apply(&mut controller, &request(&instance, "overflow"))
            .unwrap_err()
            .code,
        "capacity_exceeded"
    );
    let SessionResponse::Policies(statuses) = controller
        .dispatch(SessionOperation::List {
            instance_id: instance.instance_id,
        })
        .unwrap()
    else {
        panic!("list expected");
    };
    assert_eq!(statuses.len(), MAX_INSTANCE_SESSIONS);
    assert!(statuses.iter().all(|status| status.coverage_ready));
}
#[test]
fn canonical_identity_distinguishes_component_boundaries_and_channels() {
    let a = SessionIdentity {
        channel: "ab".into(),
        session_id: "c".into(),
        session_epoch: "d".into(),
    };
    let b = SessionIdentity {
        channel: "a".into(),
        session_id: "bc".into(),
        session_epoch: "d".into(),
    };
    assert_ne!(a.digest().unwrap(), b.digest().unwrap());
    let mut c = a.clone();
    c.channel = "console".into();
    assert_ne!(a.digest().unwrap(), c.digest().unwrap());
    c.session_id = "x".repeat(257);
    assert!(c.digest().is_err());
}
#[test]
fn original_container_dependency_remains_until_explicit_session_end() {
    let (mut controller, instance) = setup();
    let req = request(&instance, "a");
    apply(&mut controller, &req).unwrap();
    assert!(controller.depends_on(instance.registration_id));
    controller
        .dispatch(SessionOperation::Revoke {
            instance_id: instance.instance_id,
            authorization_id: req.authorization_id,
            expected_version: 1,
        })
        .unwrap();
    assert!(!controller.depends_on(instance.registration_id));
}
