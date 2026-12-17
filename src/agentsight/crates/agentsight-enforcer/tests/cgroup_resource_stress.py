#!/usr/bin/env python3
"""隔离cgroup的有界资源压测；只测普通读取拒绝，不操作既有服务或业务。"""
import argparse
import errno
import importlib.util
import json
import os
from pathlib import Path
import random
import resource
import signal
import socket
import statistics
import struct
import subprocess
import sys
import time
import uuid

HERE = Path(__file__).resolve().parent


def module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def worker(group, file):
    (group / 'cgroup.procs').write_text(str(os.getpid()))
    fd = os.open(file, os.O_RDONLY)
    print(json.dumps({'ready': True, 'pid': os.getpid()}), flush=True)
    try:
        for line in sys.stdin:
            request = json.loads(line)
            if request.get('action') == 'exit':
                break
            seconds = min(float(request['seconds']), 60)
            if not 1 <= seconds <= 60:
                raise ValueError('bounded duration required')
            begin = time.monotonic()
            usage = resource.getrusage(resource.RUSAGE_SELF)
            deadline = begin + seconds
            calls = denied = allowed = unexpected = sampled = 0
            latencies = []
            rng = random.Random(1)
            while time.monotonic() < deadline:
                for _ in range(128):
                    sample = calls % 256 == 0
                    start = time.perf_counter_ns() if sample else 0
                    try:
                        os.pread(fd, 1, 0)
                        allowed += 1
                    except OSError as error:
                        if error.errno == errno.EPERM:
                            denied += 1
                        else:
                            unexpected += 1
                    if sample:
                        value = time.perf_counter_ns() - start
                        sampled += 1
                        if len(latencies) < 4096:
                            latencies.append(value)
                        else:
                            position = rng.randrange(sampled)
                            if position < 4096:
                                latencies[position] = value
                    calls += 1
            wall = time.monotonic() - begin
            end = resource.getrusage(resource.RUSAGE_SELF)
            print(json.dumps({'calls': calls, 'denied': denied, 'allowed': allowed, 'unexpected': unexpected,
                              'seconds': wall, 'latency_samples_ns': latencies,
                              'user_cpu_seconds': end.ru_utime - usage.ru_utime,
                              'system_cpu_seconds': end.ru_stime - usage.ru_stime}), flush=True)
    finally:
        os.close(fd)


def percentile(values, percentile):
    values = sorted(values)
    if not values:
        return None
    return values[min(len(values) - 1, int((len(values) - 1) * percentile))]


def process_memory(pid):
    fields = {}
    for line in Path('/proc/%s/smaps_rollup' % pid).read_text().splitlines():
        name = line.split(':', 1)[0]
        if name in ['Rss', 'Pss', 'Swap']:
            fields[name] = int(line.split()[1])
    for line in Path('/proc/%s/status' % pid).read_text().splitlines():
        if line.startswith(('VmHWM:', 'Threads:')):
            fields[line.split(':', 1)[0]] = int(line.split()[1])
    fields['fd_count'] = len(list(Path('/proc/%s/fdinfo' % pid).iterdir()))
    raw = Path('/proc/%s/stat' % pid).read_text().rsplit(')', 1)[1].split()
    fields['cpu_ticks'] = int(raw[11]) + int(raw[12])
    return fields


def owned_maps(pid, counts=False):
    result = {}
    for entry in Path('/proc/%s/fdinfo' % pid).iterdir():
        fields = dict(line.split(':', 1) for line in entry.read_text().splitlines() if ':' in line)
        if 'map_id' not in fields:
            continue
        identity = int(fields['map_id'])
        value = json.loads(subprocess.check_output(['bpftool', '-j', 'map', 'show', 'id', str(identity)], timeout=5))
        value = value[0] if isinstance(value, list) else value
        if counts and value.get('name') == 'rules':
            entries = json.loads(subprocess.check_output(['bpftool', '-j', 'map', 'dump', 'id', str(identity)], timeout=10))
            value['actual_entries'] = len(entries)
        result[identity] = value
    return list(result.values())


def scenario(binary, output, name, roots_count, files_count, versions, readers, seconds, mount, hierarchy):
    fixture = module('cgroup_file_guard_live')
    limited = module('cgroup_syscall_native_live')
    run = output / name
    run.mkdir(mode=0o700)
    root = mount / ('sight-stress-' + uuid.uuid4().hex[:12])
    root.mkdir()
    groups = [root / ('target-%s' % index) for index in range(roots_count)]
    outside = root / 'outside'
    outside.mkdir()
    view = run / 'view'
    view.mkdir()
    for index in range(max(files_count, 1)):
        (view / ('f%03d' % index)).write_bytes(b'synthetic' * 1024)
    targets = []
    for index, group in enumerate(groups):
        group.mkdir()
        target = {'registration_id': str(uuid.uuid4()), 'kernel_boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                  'pod_uid': str(uuid.uuid4()), 'container_id': 'synthetic-stress-%s' % index,
                  'hierarchy': hierarchy, 'cgroup_id': str(group.stat().st_ino), 'root_level': 2,
                  'include_descendants': True, 'file_view_generation': 1}
        targets.append({'target': target, 'directory': str(group), 'view': str(view)})
    config = run / 'deployment.json'
    config.write_text(json.dumps({'version': 1, 'trusted_uid': os.geteuid(), 'targets': targets}))
    config.chmod(0o600)
    path = run / 'control.sock'
    holder = log = None
    actors = []
    row = {'name': name, 'hierarchy': hierarchy, 'roots': roots_count, 'files_per_root': files_count,
           'versions': versions, 'readers': readers, 'requested_seconds': seconds, 'state': 'running', 'samples': []}
    checks = []

    def check(label, condition, detail=None):
        checks.append({'case': label, 'passed': bool(condition), 'detail': detail})
        if not condition:
            raise RuntimeError(label + ': ' + str(detail))

    def call(operation):
        request = {'protocol_version': 5, 'request_id': str(uuid.uuid4()),
                   'command': {'command': 'cgroup', 'params': {'operation': operation}}}
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(5)
            stream.connect(str(path))
            stream.sendall(json.dumps(request).encode() + b'\n')
            data = b''
            while b'\n' not in data:
                part = stream.recv(65536)
                if not part or len(data) + len(part) > 1024 * 1024:
                    raise RuntimeError('invalid response')
                data += part
        response = json.loads(data.split(b'\n', 1)[0])
        check('response_correlation', response['request_id'] == request['request_id'])
        return response['result']

    def body(operation):
        response = call(operation)
        if 'Err' in response:
            raise RuntimeError(str(response['Err']))
        return response['Ok']['data']['data']

    def worker_pid():
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.settimeout(2)
            stream.connect(str(path))
            return struct.unpack('3i', stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]

    def wait_worker(previous=None):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if holder.poll() is not None:
                raise RuntimeError('holder exited; inspect holder.log')
            try:
                pid = worker_pid()
                if pid != previous:
                    body({'command': 'get_capabilities'})
                    return pid
            except OSError:
                pass
            time.sleep(0.05)
        raise RuntimeError('worker timeout')

    def policy(registration, version):
        return {'registration_id': registration, 'binding_id': str(uuid.uuid4()), 'policy_id': 'stress',
                'policy_revision': str(version), 'expected_generation': version - 1, 'policy_mode': 'enforce',
                'coverage_mode': 'file_syscalls', 'file_protection_policy': {'version': 1, 'topology_mode': 'static_at_apply',
                  'targets': [{'path': '/f%03d' % index, 'kind': 'exact_file',
                               'protections': {'read': True, 'ordinary_write': True, 'delete': True}, 'exclusions': []}
                              for index in range(files_count)]}}

    def status(request):
        return body({'command': 'get_binding', 'params': {'binding_id': request['binding_id']}})

    try:
        for index in range(readers):
            actor = fixture.Process(['python3.11', str(Path(__file__).resolve()), '--io-worker', str(groups[index % roots_count]), str(view / 'f000')], run / ('actor-%s.log' % index))
            actors.append(actor)
            check('owned_reader_ready', actor.read().get('ready'))
        if readers:
            control = fixture.Process(['python3.11', str(Path(__file__).resolve()), '--io-worker', str(outside), str(view / 'f000')], run / 'control-actor.log')
            actors.append(control)
            check('outside_control_ready', control.read().get('ready'))
        env = dict(os.environ, AGENTSIGHT_CGROUP_CONFIG=str(config), AGENTSIGHT_ENFORCER_SOCKET=str(path))
        log = (run / 'holder.log').open('w')
        holder = subprocess.Popen([str(binary)], env=env, stdout=log, stderr=log, preexec_fn=limited.restricted_caps)
        pid = wait_worker()
        row['capabilities'] = body({'command': 'get_capabilities'})
        check('nested_capabilities', row['capabilities']['cgroup']['coverage_modes'] == ['file_syscalls'])
        registered = [body({'command': 'register_cgroup_target', 'params': {
            key: item['target'][key] for key in ['kernel_boot_id', 'hierarchy', 'cgroup_id']}}) for item in targets]
        latest = {}
        update_latencies = []
        metadata = 0
        for version in range(1, versions + 1):
            for item in registered:
                request = policy(item['registration_id'], version)
                begin = time.perf_counter_ns()
                value = body({'command': 'apply_cgroup_file_policy', 'params': request})
                update_latencies.append(time.perf_counter_ns() - begin)
                check('update_enforced', value['state'] == 'enforced' and value['coverage_ready'] and value['generation'] == version)
                latest[item['registration_id']] = request
                metadata += len(json.dumps(request, separators=(',', ':')).encode())
        row['metadata_bytes_estimated'] = metadata
        row['map_inventory'] = owned_maps(holder.pid, counts=True)
        row['map_accounting_bytes'] = sum(item['bytes_memlock'] for item in row['map_inventory'])
        actual = next(item['actual_entries'] for item in row['map_inventory'] if item.get('name') == 'rules')
        check('actual_retained_rule_count', actual == roots_count * files_count * versions, actual)
        row['actual_retained_rules'] = actual
        if actual == 4096:
            request = policy(registered[0]['registration_id'], versions + 1)
            failure = call({'command': 'apply_cgroup_file_policy', 'params': request})
            check('capacity_failure_keeps_policy', failure.get('Err', {}).get('code') == 'capacity_exceeded', failure)
            row['capacity_rejection'] = failure['Err']
            for request in latest.values():
                current = status(request)
                check('old_policy_retained_after_limit', current['generation'] == versions and current['state'] == 'enforced')
        for actor in actors:
            actor.p.stdin.write((json.dumps({'seconds': seconds}) + '\n').encode())
            actor.p.stdin.flush()
        before = process_memory(holder.pid), process_memory(pid)
        started = time.monotonic()
        queries = []
        while time.monotonic() - started < seconds:
            holder_memory, worker_memory = process_memory(holder.pid), process_memory(pid)
            row['samples'].append({'seconds': time.monotonic() - started, 'holder': holder_memory, 'worker': worker_memory,
                                   'rss_kib': holder_memory['Rss'] + worker_memory['Rss'], 'pss_kib': holder_memory['Pss'] + worker_memory['Pss']})
            if latest:
                begin = time.perf_counter_ns()
                request = next(iter(latest.values()))
                value = status(request)
                queries.append(time.perf_counter_ns() - begin)
                check('live_query_enforced', value['state'] == 'enforced' and value['generation'] == versions)
            time.sleep(0.5)
        elapsed = time.monotonic() - started
        after = process_memory(holder.pid), process_memory(pid)
        frequency = os.sysconf('SC_CLK_TCK')
        row['enforcer_cpu_percent_one_core_100'] = sum(after[i]['cpu_ticks'] - before[i]['cpu_ticks'] for i in [0, 1]) / frequency / elapsed * 100
        results = [actor.read() for actor in actors]
        row['workers'] = results
        protected = results[:readers]
        for result in protected:
            check('all_target_reads_denied', result['calls'] == result['denied'] and result['allowed'] == result['unexpected'] == 0)
        if readers:
            check('outside_reads_allowed', results[-1]['calls'] == results[-1]['allowed'] and results[-1]['denied'] == results[-1]['unexpected'] == 0)
        latency = [value for result in protected for value in result['latency_samples_ns']]
        row['target_calls'] = sum(item['calls'] for item in protected)
        row['target_qps'] = row['target_calls'] / max((item['seconds'] for item in protected), default=elapsed)
        row['target_cpu_percent_one_core_100'] = sum(item['user_cpu_seconds'] + item['system_cpu_seconds'] for item in protected) / elapsed * 100
        row['duration_seconds'] = elapsed
        row['read_latency_us'] = {key: percentile(latency, value) / 1000 if latency else None for key, value in [('p50', 0.5), ('p95', 0.95), ('p99', 0.99)]}
        row['apply_latency_ms'] = {key: percentile(update_latencies, value) / 1e6 if update_latencies else None for key, value in [('p50', 0.5), ('p95', 0.95)]}
        row['query_latency_ms'] = {key: percentile(queries, value) / 1e6 if queries else None for key, value in [('p50', 0.5), ('p95', 0.95)]}
        for field in ['rss_kib', 'pss_kib']:
            values = [item[field] for item in row['samples']]
            row[field] = {'min': min(values), 'median': statistics.median(values), 'max': max(values)}
        row['holder_hwm_kib'] = after[0]['VmHWM']
        row['holder_fd_count'] = after[0]['fd_count']
        page = body({'command': 'get_cgroup_audit', 'params': {'after_sequence': 0, 'limit': 64}})
        next_page = body({'command': 'get_cgroup_audit', 'params': {'after_sequence': page['next_sequence'], 'limit': 64}})
        row['audit'] = {'retained_events': len(page['events']) + len(next_page['events']), 'history_lost': page['history_lost'],
                        'kernel_dropped': next_page['kernel_dropped'], 'malformed_events': next_page['malformed_events']}
        row['audit_ready'] = body({'command': 'get_capabilities'})['audit_ready']
        if latest:
            current = status(next(iter(latest.values())))
            check('pressure_keeps_enforcement', current['coverage_ready'] and current['state'] == 'enforced')
            old_pid = pid
            parent_status = Path('/proc/%s/status' % pid).read_text().splitlines()
            check('restart_only_owned_worker', int(next(line.split()[1] for line in parent_status if line.startswith('PPid:'))) == holder.pid)
            os.kill(pid, signal.SIGKILL)
            pid = wait_worker(old_pid)
            for request in latest.values():
                current = status(request)
                check('restart_keeps_policy', current['state'] == 'enforced' and current['generation'] == versions)
            result = actors[0].command({'seconds': 1})
            check('restart_keeps_real_denial', result['calls'] == result['denied'] and result['allowed'] == result['unexpected'] == 0)
            row['after_restart_memory'] = {'holder': process_memory(holder.pid), 'worker': process_memory(pid)}
            for item in latest.values():
                body({'command': 'detach_cgroup_file_policy', 'params': {
                    'registration_id': item['registration_id'], 'binding_id': item['binding_id'], 'expected_generation': versions}})
                body({'command': 'release_cgroup_target', 'params': {'registration_id': item['registration_id']}})
        row['state'] = 'verified'
    except Exception as error:
        row['state'] = 'failed'
        row['error'] = str(error)
    finally:
        if holder and holder.poll() is None:
            holder.send_signal(signal.SIGINT)
            try:
                holder.wait(timeout=10)
            except subprocess.TimeoutExpired:
                holder.kill()
                holder.wait()
        for actor in actors:
            actor.close()
        if log:
            log.close()
        row['checks'] = checks
        row['cleanup'] = 'Only owned holder/worker/readers exited; no production service or global pins changed; synthetic evidence and empty cgroups retained'
        (run / 'result.json').write_text(json.dumps(row, ensure_ascii=False, indent=2))
    summary = {key: row.get(key) for key in ['name', 'state', 'roots', 'files_per_root', 'versions', 'actual_retained_rules',
        'pss_kib', 'rss_kib', 'holder_hwm_kib', 'target_qps', 'target_cpu_percent_one_core_100', 'enforcer_cpu_percent_one_core_100',
        'read_latency_us', 'query_latency_ms', 'apply_latency_ms', 'audit', 'audit_ready', 'capacity_rejection', 'error']}
    print(json.dumps(summary, ensure_ascii=False), flush=True)
    return row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    parser.add_argument('--v2', action='store_true')
    parser.add_argument('--v2-mounted', type=Path)
    args = parser.parse_args()
    if args.v2:
        import shlex
        mount = Path('/data') / ('sight-stress-cgroup2-' + uuid.uuid4().hex[:12])
        mount.mkdir(mode=0o700)
        command = 'mount -t cgroup2 none {} && exec python3.11 {} {} --v2-mounted {}'.format(
            shlex.quote(str(mount)), shlex.quote(str(Path(__file__).resolve())), shlex.quote(str(args.binary.resolve())), shlex.quote(str(mount)))
        return subprocess.run(['unshare', '--mount', '--propagation', 'private', 'sh', '-c', command]).returncode
    resource.setrlimit(resource.RLIMIT_MEMLOCK, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < 8192:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(8192, hard), hard))
    mount = args.v2_mounted or Path('/sys/fs/cgroup/memory')
    hierarchy = 'v2_unified' if args.v2_mounted else 'v1_memory'
    output = Path('/data') / ('sight-resource-stress-' + uuid.uuid4().hex[:12])
    output.mkdir(mode=0o700)
    report = {'kernel': os.uname().release, 'binary': str(args.binary.resolve()), 'hierarchy': hierarchy,
              'git_head': subprocess.check_output(['git', '-C', str(HERE), 'rev-parse', 'HEAD'], text=True).strip(),
              'cpu_count': os.cpu_count(), 'affinity_cpu_count': len(os.sched_getaffinity(0)),
              'nofile_limits': resource.getrlimit(resource.RLIMIT_NOFILE), 'scenarios': [],
              'notes': ['RSS/PSS covers holder+worker only; readers/controller excluded',
                        'one CPU core=100%; enforcer CPU excludes LSM execution in target tasks',
                        'pread latency samples include Python/time/exception overhead, not pure kernel latency',
                        'BPF map bytes_memlock is accounting, not total physical kernel memory; NO_PREALLOC maps allocate entries dynamically',
                        'memlock is unlimited only in owned fixture, not production configuration or memory preallocation']}
    cases = [('idle', 1, 0, 0, 0, 10), ('one_rule', 1, 1, 1, 1, 30),
             ('eight_roots_512_rules', 8, 64, 1, 8, 30), ('retained_4096_rules', 8, 64, 8, 8, 30)]
    if args.v2_mounted:
        cases = [cases[-1]]
    for case in cases:
        row = scenario(args.binary.resolve(), output, *case, mount, hierarchy)
        report['scenarios'].append(row)
        if row['state'] != 'verified':
            break
    report['state'] = 'verified' if len(report['scenarios']) == len(cases) and all(item['state'] == 'verified' for item in report['scenarios']) else 'failed'
    (output / 'result.json').write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print(json.dumps({'state': report['state'], 'report': str(output / 'result.json')}), flush=True)
    return 0 if report['state'] == 'verified' else 1


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--io-worker':
        worker(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        raise SystemExit(main())
