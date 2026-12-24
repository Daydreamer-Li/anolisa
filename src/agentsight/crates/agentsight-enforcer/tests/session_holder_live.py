#!/usr/bin/env python3
"""Exercise the real worker/holder socket and trusted carrier handoff on synthetic objects."""
import array
import errno
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import time
import uuid

from session_native_live import CARRIER_ABI, inspect_carrier_fd


def run(harness_binary, enforcer_binary):
    tag = 'sight-handoff-' + uuid.uuid4().hex[:8]
    sockets = Path('/run') / tag
    root = Path('/sys/fs/cgroup/memory') / ('pod' + str(uuid.uuid4()))
    output = Path(__file__).resolve().parents[5] / '.qoder' / '_scratch' / tag
    sockets.mkdir(mode=0o700)
    root.mkdir()
    group = root / (uuid.uuid4().hex + uuid.uuid4().hex)
    holder_group = root / (uuid.uuid4().hex + uuid.uuid4().hex)
    group.mkdir()
    holder_group.mkdir()
    output.mkdir(parents=True, mode=0o711)
    output.chmod(0o711)  # The unprivileged actor can traverse to the synthetic business view.
    view = output / 'view'
    for name in ('a', 'b'):
        (view / name).mkdir(parents=True)
        (view / name / 'file').write_text(name)
    (view / 'control').write_text('unrelated')
    (view / 'a' / 'baseline').write_text('baseline-only')
    for relative in ('limited/blocked', 'limited/name', 'limited/pass/allowed', 'limited/pass/pinned',
                     'limited/still/blocked', 'limited/named-directory/child'):
        path = view / 'a' / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(relative)
        path.chmod(0o666)
        path.parent.chmod(0o777)
    target = dict(kernel_boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                  hierarchy='v1_memory', cgroup_id=str(group.stat().st_ino), root_level=2,
                  additional_attributes={'kubernetes': {'pod_uid': root.name[3:],
                                                        'container_id': 'containerd://' + group.name}})
    results = {}

    def check(name, ok):
        results[name] = bool(ok)
        (output / 'result.json').write_text(json.dumps(results, indent=2))
        assert ok, name

    def control(peer, action, **data):
        peer.send(json.dumps(dict(action=action, **data)).encode())
        return json.loads(peer.recv(16384))

    def request(operation, expected_error=None):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(str(sockets / 'enforcer.sock'))
            request_id = str(uuid.uuid4())
            frame = dict(protocol_version=5, request_id=request_id,
                         command=dict(command='cgroup', params=dict(operation=operation)))
            client.sendall(json.dumps(frame).encode() + b'\n')
            with client.makefile('rb') as reader:
                reply = json.loads(reader.readline(1048577))
        assert reply['request_id'] == request_id, reply
        if expected_error:
            assert reply['result']['Err']['code'] == expected_error, reply
            return None
        assert 'Ok' in reply['result'], reply
        return reply['result']['Ok']['data']['data']

    def session(command, params=None, **options):
        op = {'command': command}
        if params is not None:
            op['params'] = params
        result = request(dict(command='session', params=op), **options)
        return None if result is None else result['data']

    def worker(holder, old=None):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and holder.poll() is None:
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.connect(str(sockets / 'enforcer.sock'))
                    pid, _, _ = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if pid != old and pid > 1:
                    status = Path(f'/proc/{pid}/status').read_text().splitlines()
                    if any(line.startswith('PPid:') and int(line.split()[1]) == holder.pid for line in status):
                        return pid
            except OSError:
                pass
            time.sleep(.05)
        raise RuntimeError('owned worker did not become ready')

    def stop(child):
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)

    actor = holder = inspector = None
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer, (output / 'kernel.log').open('w') as log:
        sender, launcher = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            actor = subprocess.Popen(['unshare', '--pid', '--fork', '--mount-proc', '--kill-child', sys.executable,
                                      str(Path(__file__).with_name('session_native_live.py')), '--restricted-child', str(group), str(sockets)], stdout=subprocess.PIPE, stderr=log, text=True)
            metadata = json.loads(actor.stdout.readline())
            restrictions = metadata['restrictions']
            check('agent_is_unprivileged', restrictions['uid'] != 0 and not any(restrictions['caps'].values()))
            check('agent_bpf_syscall_is_denied', restrictions['bpf_errno'] == errno.EPERM)
            peer.settimeout(5)
            peer.connect(str(sockets / 'control.sock'))
            pid, _, _ = struct.unpack('3i', peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            inspector = subprocess.Popen([harness_binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True)
            assert json.loads(inspector.stdout.readline()) == {'ready': True}
            inspector.stdin.write(json.dumps(dict(fixture='inspect', pid=pid, namespace=metadata['namespace'], level=1)) + '\n')
            inspector.stdin.flush()
            inspected = json.loads(inspector.stdout.readline())['Ok']
            inspector.stdin.close()
            assert inspector.wait(timeout=5) == 0
            proof = {key: target[key] for key in ('cgroup_id', 'hierarchy', 'kernel_boot_id')}
            proof.update(instance_key=str(uuid.uuid4()), kernel_pid=pid,
                         start_boottime_ns=inspected['start'], pid_namespace_inode=metadata['namespace'],
                         pid_namespace_level=1, managed_directories=['/a', '/b'])
            configs = {'cgroup': dict(version=1, trusted_uid=os.geteuid(), observed_kubernetes=dict(
                           pod_uid=root.name[3:], view=str(view), file_view_generation=1)),
                       'session': dict(bootstrap_uid=os.geteuid(), instances=[proof])}
            for name, data in configs.items():
                path = output / (name + '.json')
                path.touch(mode=0o600, exist_ok=False)
                path.write_text(json.dumps(data))
            env = dict(os.environ, AGENTSIGHT_CGROUP_CONFIG=str(output / 'cgroup.json'),
                       AGENTSIGHT_ENFORCER_SOCKET=str(sockets / 'enforcer.sock'),
                       AGENTSIGHT_SESSION_CONFIG=str(output / 'session.json'),
                       AGENTSIGHT_SESSION_BOOTSTRAP_FD=str(sender.fileno()))
            def move_holder():
                (holder_group / 'cgroup.procs').write_text(str(os.getpid()))

            # Only the fixture holder's private mount namespace is modified.
            holder = subprocess.Popen(['unshare', '--mount', '--propagation', 'private',
                                       'sh', '-c', 'umount --recursive /sys/fs/cgroup && exec "$1"',
                                       'session-holder', enforcer_binary],
                                      preexec_fn=move_holder, env=env, pass_fds=(sender.fileno(),), stdout=log, stderr=log)
            sender.close()
            first_worker = worker(holder)
            mountinfo = Path(f'/proc/{holder.pid}/mountinfo').read_text()
            check('holder_has_no_cgroupfs_mount', not any(line.split(' - ', 1)[1].split()[0] in ('cgroup', 'cgroup2')
                                                          for line in mountinfo.splitlines()))
            request(dict(command='register_cgroup_target', params={key: target[key] for key in ('kernel_boot_id', 'hierarchy', 'cgroup_id')}),
                    expected_error='unsupported_environment')
            registered = request(dict(command='register_observed_cgroup_target', params=target))
            check('observed_registration_matches_target', registered['additional_attributes'] == target['additional_attributes'])
            baseline = request(dict(command='apply_cgroup_file_policy', params=dict(
                registration_id=registered['registration_id'], binding_id=str(uuid.uuid4()),
                policy_id='synthetic-baseline', policy_revision='1', expected_generation=0,
                coverage_mode='file_syscalls', policy_mode='enforce', file_protection_policy=dict(
                    version=1, topology_mode='static_at_apply', targets=[dict(
                        path='/a/baseline', kind='exact_file', exclusions=[],
                        protections=dict(read=True, ordinary_write=False, delete=False))]))))
            check('container_baseline_ready', baseline['coverage_ready'])
            params = dict(registration_id=registered['registration_id'], instance_key=proof['instance_key'])
            launcher.settimeout(5)

            def relay():
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as downstream:
                    downstream.connect(str(sockets / 'carrier.sock'))
                    peer.send(b'{"action":"receive"}')
                    data, ancillary, flags, _ = launcher.recvmsg(4096, socket.CMSG_SPACE(4), socket.MSG_CMSG_CLOEXEC)
                    fds = array.array('i')
                    for level, kind, value in ancillary:
                        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                            fds.frombytes(value)
                    try:
                        abi, rows, stride, status = json.loads(data)
                        assert not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) and len(fds) == 1
                        assert (abi, rows, stride) == (CARRIER_ABI, 1024, 64) and status['instance_key'] == proof['instance_key']
                        map_id = inspect_carrier_fd(fds[0])
                        downstream.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fds)])
                        mapped = json.loads(peer.recv(16384))
                        assert mapped == {'mapped': True}, mapped
                        assert set(status) == {'registration_id', 'instance_key', 'carrier_abi', 'coverage_ready'}
                        assert status['registration_id'] == params['registration_id']
                        launcher.send(json.dumps(dict(registration_id=status['registration_id'], carrier_abi=abi, map_id=map_id)).encode())
                    finally:
                        for fd in fds:
                            os.close(fd)

            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=1) as executor:
                delivery = executor.submit(relay)
                try:
                    instance = session('register_instance', params)
                finally:
                    delivery.result(timeout=5)
            check('registered_instance_matches_handoff', instance['instance_key'] == proof['instance_key']
                  and instance['registration_id'] == params['registration_id'])
            check('control_registration_has_no_runtime_id', set(instance) ==
                  {'registration_id', 'instance_key', 'carrier_abi', 'coverage_ready'})
            check('startup_probe_uses_unmanaged_file', control(peer, 'read', path=str(view / 'control')).get('value') == 'unrelated')
            instance = session('register_instance', params)
            check('verified_instance_ready', instance['coverage_ready'])
            policy = dict(registration_id=registered['registration_id'], session_key='a',
                          authorization_id=str(uuid.uuid4()), expected_version=0, security_version=1,
                          valid_until_ms=int(time.time() * 1000) + 60000, coverage_mode='file_syscalls')
            deny_b = dict(version=1, topology_mode='static_at_apply', targets=[
                dict(path='/b/file', kind='exact_file', exclusions=[],
                     protections=dict(read=True, ordinary_write=False, delete=False))])
            control(peer, 'mark', session_key='a')
            check('missing_policy_is_not_clear', control(peer, 'read', path=str(view / 'a/file')).get('errno') == errno.EPERM)
            identity_fields = ('registration_id', 'session_key', 'authorization_id')
            admission_a = {key: policy[key] for key in identity_fields}
            policy_a = {**policy, 'file_protection_policy': deny_b}
            check('policy_ready', session('apply', policy_a)['coverage_ready'])
            check('late_admission_preserves_first_policy',
                  session('admit_unconfigured', admission_a)['request'] == policy_a)
            check('unmatched_file_allowed', control(peer, 'read', path=str(view / 'a/file')).get('value') == 'a')
            check('baseline_deny_wins', control(peer, 'read', path=str(view / 'a/baseline')).get('errno') == errno.EPERM)
            check('session_deny_matches', control(peer, 'read', path=str(view / 'b/file')).get('errno') == errno.EPERM)
            policy_b = {**policy, 'session_key': 'b', 'authorization_id': str(uuid.uuid4())}
            admission_b = {key: policy_b[key] for key in identity_fields}
            control(peer, 'mark', session_key='b')
            check('unconfigured_denies_before_admission',
                  control(peer, 'read', path=str(view / 'b/file')).get('errno') == errno.EPERM)
            admitted = session('admit_unconfigured', admission_b)
            check('unconfigured_session_ready_without_policy_apply', admitted['coverage_ready']
                  and admitted['policy_committed'] and admitted['state'] == 'enforced'
                  and admitted['request']['security_version'] == 1 and admitted['deadline_ns'] is None
                  and 'file_protection_policy' not in admitted['request'])
            check('admission_keeps_container_deny',
                  control(peer, 'read', path=str(view / 'a/baseline')).get('errno') == errno.EPERM)
            check('same_thread_can_read_b_after_switch', control(peer, 'read', path=str(view / 'b/file')).get('value') == 'b')
            check('no_implicit_workspace_isolation', control(peer, 'read', path=str(view / 'a/file')).get('value') == 'a')
            control(peer, 'mark', session_key='a')
            os.kill(first_worker, signal.SIGKILL)
            check('replacement_worker', worker(holder, first_worker) != first_worker)
            check('policy_kept', session('get', {'authorization_id': policy['authorization_id']})['coverage_ready'])
            check('denial_kept', control(peer, 'read', path=str(view / 'b/file')).get('errno') == 1)
            events = session('get_audit', dict(after_sequence=0, limit=64))['events']
            check('audit_kept', bool(events))
            check('control_audit_uses_registration',
                  all('instance_id' not in event and 'runtime_instance_id' not in event for event in events)
                  and any(event['registration_id'] == params['registration_id']
                          and event['authorization_id'] == policy['authorization_id'] for event in events))
            empty = {**policy, 'expected_version': 1, 'security_version': 2,
                     'file_protection_policy': {**deny_b, 'targets': []}}
            cleared = session('apply', empty)
            check('empty_blacklist_committed', cleared['state'] == 'enforced' and cleared['policy_committed']
                  and cleared['coverage_ready'] and cleared['request'] == empty)
            check('clear_removes_session_deny', control(peer, 'read', path=str(view / 'b/file')).get('value') == 'b')
            check('clear_keeps_baseline_deny',
                  control(peer, 'read', path=str(view / 'a/baseline')).get('errno') == errno.EPERM)
            check('clear_leaves_unmanaged_file_access',
                  control(peer, 'read', path=str(view / 'control')).get('value') == 'unrelated')
            restored = {**policy_a, 'expected_version': 2, 'security_version': 3}
            check('reapply_commits_new_version', session('apply', restored)['request'] == restored)
            check('reapply_restores_deny_with_existing_marker',
                  control(peer, 'read', path=str(view / 'b/file')).get('errno') == errno.EPERM)
            control(peer, 'mark', session_key='b')
            check('reapply_does_not_affect_b', control(peer, 'read', path=str(view / 'b/file')).get('value') == 'b')
            control(peer, 'mark', session_key='a')
            session('revoke', dict(authorization_id=policy['authorization_id'], expected_version=1),
                    expected_error='generation_conflict')
            check('stale_revoke_does_not_remove_unmatched_access', control(peer, 'read', path=str(view / 'a/file')).get('value') == 'a')
            restrictions = dict(version=1, topology_mode='static_at_apply', targets=[
                dict(path='/a/limited', kind='directory_tree',
                     protections=dict(read=True, ordinary_write=False, delete=False), exclusions=[
                         dict(path='/a/limited/name', kind='exact_entry'),
                         dict(path='/a/limited/named-directory', kind='exact_entry'),
                         dict(path='/a/limited/pass', kind='directory_subtree'),
                         dict(path='/a/limited/still', kind='directory_subtree')]),
                dict(path='/a/limited/still', kind='directory_tree', exclusions=[],
                     protections=dict(read=True, ordinary_write=False, delete=False)),
                dict(path='/a/limited/pass/pinned', kind='exact_file', exclusions=[],
                     protections=dict(read=True, ordinary_write=True, delete=True)),
            ])
            restricted = {**restored, 'expected_version': 3, 'security_version': 4,
                          'file_protection_policy': restrictions}
            check('restrictions_committed', session('apply', restricted)['coverage_ready'])
            for relative, allowed in [('limited/blocked', False), ('limited/name', True),
                                      ('limited/pass/allowed', True), ('limited/pass/pinned', False),
                                      ('limited/still/blocked', False), ('limited/named-directory/child', False),
                                      ('baseline', False), ('file', True)]:
                outcome = control(peer, 'read', path=str(view / 'a' / relative))
                check('restriction_' + relative, 'value' in outcome if allowed else outcome.get('errno') == errno.EPERM)
            check('replacement_drops_old_deny',
                  control(peer, 'read', path=str(view / 'b/file')).get('value') == 'b')
            pinned = str(view / 'a/limited/pass/pinned')
            for action in ('write', 'unlink'):
                check('exact_file_denies_' + action, control(peer, action, path=pinned).get('errno') == errno.EPERM)
            open_path = str(view / 'a/limited/pass/allowed')
            check('tree_exclusion_keeps_ordinary_write', control(peer, 'write', path=open_path) == {})
            check('restricted_file_cannot_move_into_exception', control(peer, 'rename',
                  path=str(view / 'a/limited/blocked'), destination=str(view / 'a/limited/pass/moved')).get('errno') == errno.EPERM)
            check('unrestricted_move_still_works', control(peer, 'rename',
                  path=open_path, destination=str(view / 'a/limited/pass/renamed')) == {})
            outside = {**restricted, 'session_key': 'invalid', 'authorization_id': str(uuid.uuid4()),
                       'expected_version': 0, 'security_version': 1, 'file_protection_policy': {
                           **restrictions, 'targets': [{**restrictions['targets'][2], 'path': '/control'}]}}
            session('apply', outside, expected_error='unsupported_policy')
            admission_outside = {key: outside[key] for key in identity_fields}
            stalled = session('admit_unconfigured', admission_outside)
            check('admission_does_not_clear_failed_install', stalled['state'] == 'blocked'
                  and not stalled['coverage_ready'] and stalled['request'] == outside)
            control(peer, 'mark', session_key=outside['session_key'])
            check('failed_install_is_still_denied',
                  control(peer, 'read', path=str(view / 'a/file')).get('errno') == errno.EPERM)
            control(peer, 'mark', session_key='a')
            session('revoke', dict(authorization_id=outside['authorization_id'], expected_version=1))
            session('revoke', dict(authorization_id=policy['authorization_id'], expected_version=4))
            session('apply', {**restricted, 'expected_version': 4, 'security_version': 5},
                    expected_error='binding_conflict')
            revoked = session('admit_unconfigured', admission_a)
            check('admission_does_not_revive_revoked_session', revoked['state'] == 'revoked'
                  and not revoked['coverage_ready'])
            check('revoked_access_denied', control(peer, 'read', path=str(view / 'a/file')).get('errno') == errno.EPERM)
            control(peer, 'mark', session_key='b')
            check('revoking_a_does_not_affect_b', control(peer, 'read', path=str(view / 'b/file')).get('value') == 'b')
            deny_a = {**deny_b, 'targets': [{**deny_b['targets'][0], 'path': '/a/file'}]}
            long_lived = {**policy_b, 'expected_version': 1, 'security_version': 2,
                          'lifetime': 'instance', 'file_protection_policy': deny_a}
            del long_lived['valid_until_ms']
            indefinitely = session('apply', long_lived)
            check('instance_lifetime_ready', indefinitely['coverage_ready'] and indefinitely['deadline_ns'] is None)
            check('admission_retry_preserves_later_blacklist',
                  session('admit_unconfigured', admission_b)['request'] == long_lived
                  and control(peer, 'read', path=str(view / 'a/file')).get('errno') == errno.EPERM)
            b_path = str(view / 'b/file')
            peer.send(json.dumps(dict(action='lifetime_probe', path=b_path)).encode())
            payload, ancillary, flags, _ = peer.recvmsg(4096, socket.CMSG_SPACE(4), socket.MSG_CMSG_CLOEXEC)
            assert payload == b'{}' and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            level, kind, fd = ancillary[0]
            assert (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS)
            with socket.socket(fileno=struct.unpack('i', fd)[0]) as probe:
                probe.settimeout(5)
                probe.send(b'read')
                check('descendant_allowed_while_runtime_alive', json.loads(probe.recv(4096)).get('value') == 'b')
                control(peer, 'exit_leader', session_key='b', path=b_path)
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    if any(line.startswith('State:') and line.split()[1] == 'Z'
                           for line in Path(f'/proc/{pid}/status').read_text().splitlines()):
                        break
                    time.sleep(0.01)
                else:
                    raise AssertionError('runtime leader did not exit')
                peer.send(b'read')
                check('worker_authorized_after_leader_exit', json.loads(peer.recv(4096)).get('value') == 'b')
                peer.send(b'exit')
                while Path(f'/proc/{pid}').exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                check('runtime_last_thread_exited', not Path(f'/proc/{pid}').exists())
                probe.send(b'read')
                check('surviving_descendant_denied_after_runtime_exit', json.loads(probe.recv(4096)).get('errno') == errno.EPERM)
            ended = session('get', dict(authorization_id=policy_b['authorization_id']))
            check('destroyed_instance_is_terminal', ended['state'] == 'revoked'
                  and 'session_instance_destroyed' in ended['gaps'] and not ended['coverage_ready'])
            session('apply', long_lived, expected_error='target_stale')
            session('register_instance', {**params, 'instance_key': str(uuid.uuid4())},
                    expected_error='registration_conflict')
            check('destroyed_runtime_registration_cannot_be_rebound', True)
            request(dict(command='detach_cgroup_file_policy', params={key: baseline[key] for key in ('binding_id',)} |
                         dict(registration_id=registered['registration_id'], expected_generation=baseline['generation'])))
            request(dict(command='release_cgroup_target', params=dict(registration_id=registered['registration_id'])))
            new_policy = {**policy, 'session_key': 'new-a', 'authorization_id': str(uuid.uuid4())}
            session('apply', new_policy, expected_error='target_stale')
            session('admit_unconfigured', {key: new_policy[key] for key in identity_fields},
                    expected_error='target_stale')
            check('released_target_cannot_accept_new_session_policy_or_admission', True)
            print(output / 'result.json')
        finally:
            sender.close()
            launcher.close()
            stop(holder)
            stop(actor)
            stop(inspector)


if __name__ == '__main__':
    run(*[str(Path(path).resolve()) for path in sys.argv[1:]])
