#!/usr/bin/env python3
"""Bounded 256-entry queue/restart and ten-minute signed workload on owned nodes.

Use a pre-generated workload-fixture --accounts 8 --transfers 40 input set.
One identical signed fixture can be measured on both architectures. Outputs and
node homes are private, never overwritten. No existing/live node is contacted.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import signal
import shutil
import subprocess
import time

spec=importlib.util.spec_from_file_location('soak',Path(__file__).with_name('network-soak.py'))
soak=importlib.util.module_from_spec(spec);spec.loader.exec_module(soak)
w=soak.w

def witness_id(data):
    frame=(4).to_bytes(2,'little')+len(data).to_bytes(4,'little')+data
    return hashlib.sha384(frame).hexdigest()+hashlib.sha3_384(frame).hexdigest()

def occupancy_band(prior):
    for start,end in [(0,31),(32,63),(64,127),(128,255)]:
        if start<=prior<=end:return f'{start}-{end}'
    raise ValueError('occupancy outside the fixed 256-transaction profile')


def burst_schedule(accounts,order):
    if order=='rotated':return [(r,(r+offset)%8) for r in range(32) for offset in range(8)]
    w.require(order=='account','unknown burst order')
    return [(r,a) for a in sorted(range(8),key=lambda a:bytes.fromhex(accounts[a]['id'])) for r in range(32)]

def snapshot(home):
    raw=(home/'pool.bin').read_bytes()
    w.require(len(raw)>=68 and len(raw)<=128*1024**2+68 and raw[:12]==b'AEGISPOOL001','invalid queue envelope')
    w.require(int.from_bytes(raw[12:20],'little')==len(raw)-68,'queue length mismatch')
    w.require(hashlib.sha384(raw[:-48]).digest()==raw[-48:],'queue checksum mismatch')
    payload=raw[20:-48];offset=0;ids=[]
    while offset<len(payload):
        w.require(offset+4<=len(payload),'truncated queue frame')
        size=int.from_bytes(payload[offset:offset+4],'little');offset+=4
        w.require(0<size<=256*1024 and offset+size<=len(payload),'invalid queue transaction frame')
        ids.append(witness_id(payload[offset:offset+size]));offset+=size
        w.require(len(ids)<=16384,'too many queue entries')
    return {'file_bytes':len(raw),'payload_bytes':len(payload),'transactions':len(ids),
            'sha256':hashlib.sha256(raw).hexdigest(),'transaction_ids':ids}

def process_io(process):
    if platform.system()=='Linux':
        values={key:int(value) for key,value in (line.split(':',1) for line in Path(f'/proc/{process.pid}/io').read_text().splitlines())}
        return {'source':'proc_pid_io',**values}
    w.require(os.name=='nt','process I/O sampling supports Windows/Linux only')
    command=(f'Get-CimInstance Win32_Process -Filter "ProcessId={int(process.pid)}" | '
             'Select-Object ProcessId,ReadTransferCount,WriteTransferCount,ReadOperationCount,WriteOperationCount | ConvertTo-Json -Compress')
    result=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',command],capture_output=True,text=True,check=True,timeout=15)
    row=json.loads(result.stdout)
    w.require(row and int(row['ProcessId'])==process.pid,'process I/O sample missing')
    return {'source':'Win32_Process','read_transfer_bytes':int(row['ReadTransferCount']),
            'write_transfer_bytes':int(row['WriteTransferCount']),'read_operations':int(row['ReadOperationCount']),
            'write_operations':int(row['WriteOperationCount'])}

def run(args,root):
    fixture=args.fixture_dir.resolve();executable=args.node_bin.resolve()
    inputs=json.loads((fixture/'fixture.json').read_text())
    w.require(len(inputs['accounts'])==8 and inputs['transfers_per_account']==40,'requires eight accounts and forty transfers each')
    manifest={str(p.relative_to(fixture)):w.sha256(p) for p in fixture.rglob('*') if p.is_file()}
    transfers={(r,a):(fixture/f'transfer-{r:03}-{a:02}.tx').read_bytes() for r in range(40) for a in range(8)}
    ids={key:witness_id(value) for key,value in transfers.items()}
    telemetry=w.Telemetry(root);owned=[];nodes=[];all_nodes=[]
    guard=soak.Guard(root,telemetry,owned,nodes)
    guard.limits.update(wall_seconds=3600,node_cpu_seconds=900,tls_bytes=128*1024**2)
    samples=[];markers=[];mining=[];phases={}
    before={}
    try:
        def start(role,home=None):
            home=root/role if home is None else home
            if not home.exists():
                subprocess.run([str(executable),'--home',str(home),'net','bootstrap','--from',str(fixture/'genesis')],check=True,stdout=subprocess.DEVNULL,timeout=30)
            node=w.Node(executable,home,role,telemetry,startup_timeout=300,owned=owned)
            nodes.append(node);all_nodes.append(node)
            w.require(node.status()['build_revision']==args.revision,'node revision mismatch')
            return node
        origin=start('origin');follower=start('follower');w.pin([origin,follower])
        for node in nodes:w.wait_status(node,lambda s:s['synced'] and s['peers']==1,timeout=300)
        for account in range(8):
            origin.request('POST','/tx',(fixture/f'create-{account:02}.tx').read_bytes())
            w.require(origin.admin('mine').startswith(b'mined '),'account enrollment mining failed')
        tip=origin.status()['tip'];w.wait_status(follower,lambda s:s['tip']==tip,timeout=300)
        before={str(n.home):w.disk_bytes(n.home) for n in nodes}
        def marker(name):
            row={'name':name,'nodes':{n.label:{'status':n.status(),'snapshot':snapshot(n.home),'process_io':process_io(n.process),
                                             'logical_file_bytes':soak.stable_disk_bytes(n.home)} for n in nodes}}
            markers.append(row);(root/'checkpoints.json').write_text(json.dumps(markers,indent=2))
        marker('empty-after-enrollment')
        # The append diagnostic can verify faster than the public 60-RPS RPC
        # limit. Drain enrollment's rate window and pace at most 40 admissions/s;
        # waiting is outside each RPC latency sample, inside burst wall time.
        if args.burst_order=='account':guard.sleep(1.1)
        burst=time.monotonic()
        for r,account in burst_schedule(inputs['accounts'],args.burst_order):
            began=time.monotonic()
            tx=transfers[r,account]
            _,ms=w.timed(lambda tx=tx:origin.request('POST','/tx',tx))
            prior=len(samples);samples.append({'prior_occupancy':prior,'band':occupancy_band(prior),'ms':ms,'bytes':len(tx)})
            guard.check()
            if len(samples) in [32,64,128,256]:marker(f'queued-{len(samples)}')
            if args.burst_order=='account':guard.sleep(max(0,.025-(time.monotonic()-began)))
        phases['burst_seconds']=time.monotonic()-burst
        w.require(origin.status()['mempool_txs']==256,'origin did not retain 256 entries')
        w.wait_status(follower,lambda s:s['mempool_txs']==256,timeout=300)
        expected={ids[r,a] for r in range(32) for a in range(8)}
        for node in nodes:w.require(set(snapshot(node.home)['transaction_ids'])==expected,'full snapshot lost acknowledged entries')
        # Every account is at its quota; the next genuine nonce cannot evict an acknowledgement.
        for account in range(8):origin.request('POST','/tx',transfers[32,account],expected=429)
        marker('full-replicated')
        old_snapshot=snapshot(origin.home);old_status=origin.status();identity=origin.peer_id
        telemetry.sample();guard.expected_exits.add(origin.process);nodes.remove(origin)
        origin.process.kill();origin.process.wait(timeout=10);origin.close()
        # Consistent disposable checkpoint retained for a separate old-binary
        # comparison. It contains temporary transport keys and stays private.
        full_home=root/'full-queue-home'
        w.require(full_home.resolve().is_relative_to(root.resolve()),'invalid checkpoint destination')
        shutil.copytree(origin.home,full_home)
        restart=time.monotonic();origin=start('origin-restart',origin.home)
        phases['restart_ms']=(time.monotonic()-restart)*1000
        w.require(origin.peer_id==identity,'restart changed transport identity')
        w.require(origin.status()['tip']==old_status['tip'] and origin.status()['mempool_txs']==256,'restart changed checkpoint or pending count')
        w.require(snapshot(origin.home)['sha256']==old_snapshot['sha256'],'restart changed acknowledged queue bytes')
        w.pin([origin,follower]);w.wait_status(origin,lambda s:s['synced'],timeout=300)
        marker('after-abrupt-restart')
        # Larger than one block: require progress and preserve the unselected suffix.
        drain=time.monotonic()
        for _ in range(8):
            before_count=origin.status()['mempool_txs']
            if not before_count:break
            response,ms=w.timed(lambda:origin.admin('mine'))
            w.require(response.startswith(b'mined '),'oversized queue mining failed')
            after=origin.status();w.require(after['mempool_txs']<before_count,'mining made no queue progress')
            mining.append({'before':before_count,'after':after['mempool_txs'],'ms':ms,'height':after['height']})
            guard.check()
        w.require(origin.status()['mempool_txs']==0 and len(mining)>=2,'256 entries should drain across multiple bounded blocks')
        phases['drain_seconds']=time.monotonic()-drain
        tip=origin.status()['tip'];w.wait_status(follower,lambda s:s['tip']==tip and s['mempool_txs']==0,timeout=300)
        marker('drained')
        paced=time.monotonic();paced_admission=[];paced_mine=[]
        for r in range(32,40):
            began=time.monotonic()
            for offset in range(8):
                account=(r+offset)%8;tx=transfers[r,account]
                _,ms=w.timed(lambda tx=tx:origin.request('POST','/tx',tx));paced_admission.append(ms)
            response,ms=w.timed(lambda:origin.admin('mine'));w.require(response.startswith(b'mined '),'paced mining failed');paced_mine.append(ms)
            tip=origin.status()['tip'];w.wait_status(follower,lambda s:s['tip']==tip and s['mempool_txs']==0,timeout=300)
            (root/'progress.json').write_text(json.dumps({'paced_round':r-31,'height':origin.status()['height']}))
            guard.sleep(max(0,args.duration_seconds/8-(time.monotonic()-began)))
        phases['paced_seconds']=time.monotonic()-paced
        final=origin.status();late=start('late');before[str(late.home)]=w.disk_bytes(late.home)
        _,sync_ms=w.timed(lambda:(w.pin([origin,late]),w.wait_status(late,lambda s:s['tip']==final['tip'] and s['synced'],timeout=300)))
        phases['fresh_sync_ms']=sync_ms
        for node in nodes:
            state=w.wait_status(node,lambda s:s['tip']==final['tip'] and s['mempool_txs']==0,timeout=300)
            w.require(state['state']==final['state'] and state['storage_ready'] and state['invalid_blocks']==state['peer_violations']==0,'final state/readiness/peer failure')
            w.require(snapshot(node.home)['transactions']==0,'confirmed entries remain persisted')
            for account in inputs['accounts']+[{'id':inputs['treasury'],'balance':inputs['treasury_balance'],'nonce':inputs['treasury_nonce']}]:
                actual=json.loads(node.request('GET','/account/'+account['id']))
                w.require(int(actual['balance_atomic'])==account['balance'] and actual['nonce']==account['nonce'],'balance/nonce mismatch')
            # Throttle well below the public 60-RPS limit; check every exact ID.
            for txid in ids.values():
                time.sleep(.04)
                receipt=json.loads(node.request('GET','/tx/'+txid))
                w.require(receipt['status']=='canonical' and receipt['identity']['transaction_id']==txid and receipt['checkpoint']['tip']==final['tip'],'exact canonical receipt mismatch')
                guard.check()
        marker('final')
        telemetry.close();guard.close();guard.check()
        w.require(not telemetry.results.get('sampling_errors'),'missing resource samples')
        for node in all_nodes:w.require(telemetry.results.get(node.label,{}).get('samples',0)>0,'missing owned-process resource sample')
        result={'checks_passed':True,'revision':args.revision,'input_revision':inputs['build_revision'],
                'node_sha256':w.sha256(executable),'driver_sha256':w.sha256(Path(__file__)),
                'shared_driver_sha256':w.sha256(Path(__file__).with_name('network-workload.py')),
                'guard_driver_sha256':w.sha256(Path(__file__).with_name('network-soak.py')),
                'input_manifest':manifest,'platform':platform.platform(),'python':platform.python_version(),
                'accounts':8,'transfers':320,'peak_queue':256,'burst_order':args.burst_order,
                'admission_rate_cap':40 if args.burst_order=='account' else None,'limits':guard.limits,'startup_deadline_seconds':300,
                'phases':phases,'admission_ms':w.stats([s['ms'] for s in samples]),
                'admission_by_occupancy':{band:w.stats([s['ms'] for s in samples if s['band']==band]) for band in ['0-31','32-63','64-127','128-255']},
                'samples':samples,'mining_batches':mining,'paced_admission_ms':w.stats(paced_admission),'paced_mine_ms':w.stats(paced_mine),
                'resources':telemetry.results,'tls_bytes':sum(n.proxy.count() for n in all_nodes),'checkpoints':markers,
                'disk':{n.label:{'logical_bytes':w.disk_bytes(n.home),'growth_bytes':w.disk_bytes(n.home)-before[str(n.home)]} for n in nodes},
                'final_height':final['height'],'final_state':final['state'],'canonical_receipts_checked':len(ids)*len(nodes)}
        return result
    except BaseException as error:
        (root/'failure.json').write_text(json.dumps({'error':str(error),'resource_stop':guard.reason}))
        raise
    finally:
        guard.close();telemetry.close()
        for node in reversed(all_nodes):node.close()

def main():
    def interrupted(_signal,_frame):raise KeyboardInterrupt('cleaning up owned queue workload nodes')
    signal.signal(signal.SIGTERM,interrupted)
    if hasattr(signal,'SIGHUP'):signal.signal(signal.SIGHUP,interrupted)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--node-bin',type=Path,required=True);parser.add_argument('--fixture-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--revision',required=True)
    parser.add_argument('--duration-seconds',type=float,default=600)
    parser.add_argument('--burst-order',choices=['rotated','account'],default='rotated',
                        help='rotated interleaving or strict subject/nonce append order')
    args=parser.parse_args()
    w.require(0<=args.duration_seconds<=900 and args.duration_seconds==args.duration_seconds,'duration must be 0..900')
    w.require(len(args.revision)==40 and all(c in '0123456789abcdef' for c in args.revision),'full revision required')
    root=args.output.resolve();w.require(not root.exists(),'refusing to overwrite measurement output');root.mkdir(parents=True,mode=0o700)
    result=run(args,root);(root/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'checks_passed':True,'transfers':320,'peak_queue':256,'mining_batches':len(result['mining_batches'])}))

if __name__=='__main__':main()
