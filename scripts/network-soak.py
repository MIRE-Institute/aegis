#!/usr/bin/env python3
"""Real-signed multi-account soak. Own disposable loopback processes only."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import threading
import time

spec = importlib.util.spec_from_file_location("workload", Path(__file__).with_name("network-workload.py"))
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)


def exceeded(resources, elapsed, logical_bytes, tls_bytes, free_bytes, limits):
    """Pure stop policy, shared by live monitoring and boundary tests."""
    if elapsed > limits["wall_seconds"]:
        return "wall time"
    if logical_bytes > limits["logical_bytes"]:
        return "logical file bytes"
    if tls_bytes > limits["tls_bytes"]:
        return "peer TLS bytes"
    if free_bytes < limits["free_bytes"]:
        return "free filesystem bytes"
    for role, row in resources.items():
        if role == "sampling_errors":
            continue
        if row["peak_rss_bytes"] > limits["rss_bytes"]:
            return f"{role} RSS"
        maximum = limits["fixture_cpu_seconds"] if role == "fixture" else limits["node_cpu_seconds"]
        if row["last_cpu_seconds"] > maximum:
            return f"{role} CPU time"
    return None


class Guard:
    def __init__(self, root, telemetry, owned, nodes):
        self.root, self.telemetry, self.owned, self.nodes = root, telemetry, owned, nodes
        self.started = time.monotonic()
        self.limits = {"wall_seconds": 3600, "logical_bytes": 128*1024**2,
                       "tls_bytes": 64*1024**2, "free_bytes": 1024**3,
                       "rss_bytes": 512*1024**2, "node_cpu_seconds": 120,
                       "fixture_cpu_seconds": 1800}
        self.reason = None
        self.expected_exits = set()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.monitor, daemon=True)
        self.thread.start()

    def monitor(self):
        while not self.stop.wait(2):
            try:
                reason = exceeded(dict(self.telemetry.results), time.monotonic()-self.started,
                                  stable_disk_bytes(self.root), sum(n.proxy.count() for n in list(self.nodes)),
                                  shutil.disk_usage(self.root).free, self.limits)
                if platform.system() == "Linux":
                    available = int(next(line for line in Path('/proc/meminfo').read_text().splitlines()
                                         if line.startswith('MemAvailable:')).split()[1])*1024
                    if available < 1024**3:
                        reason = "host available memory below 1 GiB"
                if self.telemetry.results.get("sampling_errors"):
                    reason = "resource sampling failed"
                if any(n.process.poll() is not None and n.process not in self.expected_exits for n in list(self.nodes)):
                    reason = "owned node exited unexpectedly"
                if reason:
                    self.reason = reason
                    for process in list(self.owned):
                        if process.poll() is None:
                            process.kill()
                    return
            except BaseException as error:
                self.reason = "resource guard failed: " + type(error).__name__
                for process in list(self.owned):
                    if process.poll() is None:
                        process.kill()
                return

    def check(self):
        if self.telemetry.results.get("sampling_errors"):
            self.reason = "resource sampling failed"
        if self.reason is None:
            self.reason = exceeded(dict(self.telemetry.results), time.monotonic()-self.started,
                                   stable_disk_bytes(self.root), sum(n.proxy.count() for n in list(self.nodes)),
                                   shutil.disk_usage(self.root).free, self.limits)
        w.require(self.reason is None, "resource stop: " + str(self.reason))

    def sleep(self, seconds):
        deadline = time.monotonic()+seconds
        while time.monotonic() < deadline:
            self.check()
            time.sleep(min(.2, max(0, deadline-time.monotonic())))

    def close(self):
        self.stop.set()
        self.thread.join(timeout=10)
        w.require(not self.thread.is_alive(), "resource guard did not stop")


def stable_disk_bytes(root):
    # Atomic commit renames can remove an entry between enumeration and stat.
    total = 0
    for path in root.rglob('*'):
        try:
            if path.is_file():
                total += path.stat().st_size
        except FileNotFoundError:
            continue
    return total


def run(args, root):
    telemetry = w.Telemetry(root)
    owned, nodes = [], []
    guard = Guard(root, telemetry, owned, nodes)
    executable, fixture_bin = args.node_bin.resolve(), args.fixture_bin.resolve()
    fixture = root/'fixture'
    try:
        with (root/'fixture.log').open('w') as log:
            generator = subprocess.Popen([str(fixture_bin), '--output', str(fixture), '--accounts', '4',
                                          '--transfers', '24'], stdout=log, stderr=log)
            owned.append(generator)
            telemetry.add('fixture', generator.pid)
            w.require(generator.wait(timeout=2400) == 0, 'fixture generation failed')
        guard.check()
        inputs = json.loads((fixture/'fixture.json').read_text())
        w.require(inputs['build_revision'] == args.revision, 'fixture revision mismatch')

        def start(role):
            home = root/role
            subprocess.run([str(executable), '--home', str(home), 'net', 'bootstrap', '--from',
                            str(fixture/'genesis')], check=True, stdout=subprocess.DEVNULL, timeout=30)
            node = w.Node(executable, home, role, telemetry)
            nodes.append(node)
            owned.append(node.process)
            w.require(node.status()['build_revision'] == args.revision, 'node revision mismatch')
            return node

        origin, follower = start('origin'), start('follower')
        w.pin(nodes)
        for node in nodes:
            w.wait_status(node, lambda s: s['peers'] == 1)
        for index in range(4):
            origin.request('POST', '/tx', (fixture/f'create-{index:02}.tx').read_bytes())
            origin.admin('mine')
        enrollment_tip = origin.status()['tip']
        w.wait_status(follower, lambda s: s['tip'] == enrollment_tip)
        before = {n.label:w.disk_bytes(n.home) for n in nodes}
        admission, mining, rounds = [], [], []
        # Rotate sender order each round so one sender does not always lead.
        burst_started = time.monotonic()
        for round_index in range(16):
            for offset in range(4):
                index = (round_index+offset) % 4
                tx = (fixture/f'transfer-{round_index:03}-{index:02}.tx').read_bytes()
                _, ms = w.timed(lambda tx=tx: origin.request('POST', '/tx', tx))
                admission.append(ms)
                guard.check()
        pool = origin.status()
        w.require(pool['mempool_txs'] == 64, 'multi-account queue did not reach 64')
        _, burst_mine = w.timed(lambda: origin.admin('mine'))
        burst_seconds = time.monotonic()-burst_started
        tip = origin.status()['tip']
        w.wait_status(follower, lambda s: s['tip'] == tip and s['mempool_txs'] == 0)
        paced_started = time.monotonic()
        paused_height = None
        reconnect_ms = None
        for tick, round_index in enumerate(range(16,24)):
            began = time.monotonic()
            if tick == 2:
                follower.admin('pause')
                paused_height = w.wait_status(follower, lambda s:s['paused'] and s['peers']==0)['height']
            for offset in range(4):
                index = (round_index+offset) % 4
                tx = (fixture/f'transfer-{round_index:03}-{index:02}.tx').read_bytes()
                _, ms = w.timed(lambda tx=tx: origin.request('POST','/tx',tx))
                admission.append(ms)
            _, ms = w.timed(lambda:origin.admin('mine'))
            mining.append(ms)
            current = origin.status()
            w.require(current['mempool_txs']==0, 'mined round remains pooled')
            if tick in [2,3]:
                w.require(follower.status()['height']==paused_height, 'paused follower advanced')
            if tick == 4:
                follower.admin('resume')
                _, reconnect_ms = w.timed(lambda:w.wait_status(follower,lambda s:s['tip']==current['tip'] and s['synced']))
            if tick not in [2,3]:
                w.wait_status(follower, lambda s:s['tip']==current['tip'])
            rounds.append({'round':tick,'height':current['height'],'elapsed_seconds':time.monotonic()-paced_started})
            (root/'progress.json').write_text(json.dumps(rounds))
            guard.sleep(max(0,args.duration_seconds/8-(time.monotonic()-began)))
        paced_seconds=time.monotonic()-paced_started
        final=origin.status()
        late=start('late')
        before['late']=w.disk_bytes(late.home)
        w.require(late.status()['height']==0,'late node did not start at genesis')
        _, genesis_ms=w.timed(lambda:(w.pin([origin,late]),w.wait_status(late,lambda s:s['tip']==final['tip'] and s['synced'])))
        finals={}
        for node in nodes:
            s=w.wait_status(node,lambda s:s['tip']==final['tip'] and s['mempool_txs']==0)
            w.require(s['state']==final['state'] and s['mempool_bytes']==0,'final state/pool mismatch')
            w.require(s['height']==13 and s['invalid_blocks']==0 and s['peer_violations']==0,'honest traffic rejected')
            for account in inputs['accounts']+[{'id':inputs['treasury'],'balance':inputs['treasury_balance'],'nonce':inputs['treasury_nonce']}]:
                actual=json.loads(node.request('GET','/account/'+account['id']))
                w.require(int(actual['balance_atomic'])==account['balance'] and actual['nonce']==account['nonce'],'account balance/nonce mismatch')
            finals[node.label]={k:s[k] for k in ['height','mempool_txs','mempool_bytes','invalid_blocks','peer_violations','timeouts','tls_errors']}
        telemetry.close()
        guard.close()
        guard.check()
        for role in ['fixture','origin','follower','late']:
            w.require(telemetry.results.get(role,{}).get('samples',0)>0,'missing resource samples')
        return {'checks_passed':True,'revision':args.revision,'driver_sha256':w.sha256(Path(__file__)),
                'shared_driver_sha256':w.sha256(Path(__file__).with_name('network-workload.py')),
                'node_sha256':w.sha256(executable),'fixture_sha256':w.sha256(fixture_bin),
                'platform':platform.platform(),'python':platform.python_version(),
                'accounts':4,'transfers':96,'fixture':inputs,'limits':guard.limits,
                'burst':{'transactions':64,'seconds':burst_seconds,'mine_ms':burst_mine,'pool_bytes':pool['mempool_bytes']},
                'admission_ms':w.stats(admission),'paced_mine_ms':w.stats(mining),
                'paced_seconds':paced_seconds,'rounds':rounds,'reconnect_ms':reconnect_ms,
                'genesis_sync_ms':genesis_ms,'tls_bytes':sum(n.proxy.count() for n in nodes),
                'disk':{n.label:{'logical_bytes':w.disk_bytes(n.home),'growth_bytes':w.disk_bytes(n.home)-before[n.label]} for n in nodes},
                'resources':telemetry.results,'final_status':finals}
    except BaseException as error:
        (root/'failure.json').write_text(json.dumps({'error':str(error),'resource_stop':guard.reason}))
        raise
    finally:
        guard.close()
        telemetry.close()
        for process in owned:
            if process.poll() is None and all(process is not n.process for n in nodes):
                process.kill()
                process.wait(timeout=10)
        errors=[]
        for node in reversed(nodes):
            try:
                node.close()
            except BaseException as error:
                errors.append(type(error).__name__)
        w.require(not errors,'owned node cleanup failed: '+str(errors))


def main():
    def interrupted(_signum,_frame):
        raise KeyboardInterrupt('cleaning up owned soak processes')
    signal.signal(signal.SIGTERM,interrupted)
    if hasattr(signal,'SIGHUP'):
        signal.signal(signal.SIGHUP,interrupted)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--node-bin',type=Path,required=True)
    parser.add_argument('--fixture-bin',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--revision',required=True)
    parser.add_argument('--duration-seconds',type=float,default=600)
    args=parser.parse_args()
    w.require(0<=args.duration_seconds<=900 and args.duration_seconds==args.duration_seconds,'duration must be 0..900 seconds')
    w.require(len(args.revision)==40 and all(c in '0123456789abcdef' for c in args.revision),'full revision required')
    root=args.output.resolve()
    w.require(not root.exists(),'refusing to overwrite output')
    root.mkdir(parents=True,mode=0o700)
    result=run(args,root)
    (root/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'checks_passed':True,'transfers':96,'paced_seconds':result['paced_seconds']}))


if __name__=='__main__':
    main()
