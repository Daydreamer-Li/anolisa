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
                                      str(Path(__file__).with_name('session_native_live.py')), '--restricted-actor', str(group), str(sockets)], stdout=subprocess.PIPE, stderr=log, text=True)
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
                        launcher.send(json.dumps(dict(instance_id=status['instance_id'], carrier_abi=abi, map_id=map_id)).encode())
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
            check('registered_instance_matches_handoff', instance['instance_key'] == proof['instance_key'])
            check('startup_probe_uses_unmanaged_file', control(peer, 'read', path=str(view / 'control')).get('value') == 'unrelated')
            instance = session('register_instance', params)
            check('verified_instance_ready', instance['coverage_ready'])
            policy = dict(instance_id=instance['instance_id'], session_key='a',
                          authorization_id=str(uuid.uuid4()), expected_version=0, security_version=1,
                          valid_until_ms=int(time.time() * 1000) + 60000, coverage_mode='file_syscalls',
                          grants=[dict(path='/a', permissions=3)])
            check('policy_ready', session('apply', policy)['coverage_ready'])
            control(peer, 'mark', session_key='a')
            check('own_file_allowed', control(peer, 'read', path=str(view / 'a/file')).get('value') == 'a')
            check('baseline_deny_wins', control(peer, 'read', path=str(view / 'a/baseline')).get('errno') == 1)
            check('other_session_file_denied', control(peer, 'read', path=str(view / 'b/file')).get('errno') == 1)
            policy_b = {**policy, 'session_key': 'b', 'authorization_id': str(uuid.uuid4()),
                        'grants': [dict(path='/b', permissions=3)]}
            check('second_session_ready', session('apply', policy_b)['coverage_ready'])
            control(peer, 'mark', session_key='b')
            check('same_thread_can_read_b_after_switch', control(peer, 'read', path=str(view / 'b/file')).get('value') == 'b')
            check('same_thread_cannot_read_a_as_b', control(peer, 'read', path=str(view / 'a/file')).get('errno') == 1)
            control(peer, 'mark', session_key='a')
            os.kill(first_worker, signal.SIGKILL)
            check('replacement_worker', worker(holder, first_worker) != first_worker)
            check('policy_kept', session('get', {'authorization_id': policy['authorization_id']})['coverage_ready'])
            check('denial_kept', control(peer, 'read', path=str(view / 'b/file')).get('errno') == 1)
            check('audit_kept', bool(session('get_audit', dict(after_sequence=0, limit=64))['events']))
            empty = {**policy, 'expected_version': 1, 'security_version': 2, 'grants': []}
            cleared = session('apply', empty)
            check('empty_grants_committed', cleared['state'] == 'enforced' and cleared['policy_committed']
                  and cleared['coverage_ready'] and cleared['request'] == empty)
            check('empty_grants_denies_previously_allowed_file',
                  control(peer, 'read', path=str(view / 'a/file')).get('errno') == errno.EPERM)
            check('empty_grants_leaves_unmanaged_file_access',
                  control(peer, 'read', path=str(view / 'control')).get('value') == 'unrelated')
            control(peer, 'mark', session_key='b')
            check('empty_grants_does_not_affect_b', control(peer, 'read', path=str(view / 'b/file')).get('value') == 'b')
            control(peer, 'mark', session_key='a')
            restored = {**policy, 'expected_version': 2, 'security_version': 3}
            check('restore_commits_new_version', session('apply', restored)['request'] == restored)
            check('restore_works_with_existing_marker', control(peer, 'read', path=str(view / 'a/file')).get('value') == 'a')
            check('restoring_does_not_override_baseline',
                  control(peer, 'read', path=str(view / 'a/baseline')).get('errno') == errno.EPERM)
            session('revoke', dict(authorization_id=policy['authorization_id'], expected_version=1),
                    expected_error='generation_conflict')
            check('stale_revoke_does_not_remove_restored_access', control(peer, 'read', path=str(view / 'a/file')).get('value') == 'a')
            session('revoke', dict(authorization_id=policy['authorization_id'], expected_version=3))
            session('apply', {**restored, 'expected_version': 3, 'security_version': 4},
                    expected_error='binding_conflict')
            check('revoked_access_denied', control(peer, 'read', path=str(view / 'a/file')).get('errno') == errno.EPERM)
            control(peer, 'mark', session_key='b')
            check('revoking_a_does_not_affect_b', control(peer, 'read', path=str(view / 'b/file')).get('value') == 'b')
            session('revoke', dict(authorization_id=policy_b['authorization_id'], expected_version=1))
            request(dict(command='detach_cgroup_file_policy', params={key: baseline[key] for key in ('binding_id',)} |
                         dict(registration_id=registered['registration_id'], expected_generation=baseline['generation'])))
            request(dict(command='release_cgroup_target', params=dict(registration_id=registered['registration_id'])))
            new_policy = {**policy, 'session_key': 'new-a', 'authorization_id': str(uuid.uuid4())}
            session('apply', new_policy, expected_error='target_stale')
            check('released_target_cannot_accept_new_session_policy', True)
            print(output / 'result.json')
        finally:
            sender.close()
            launcher.close()
            stop(holder)
            stop(actor)
            stop(inspector)


if __name__ == '__main__':
    run(*[str(Path(path).resolve()) for path in sys.argv[1:]])
