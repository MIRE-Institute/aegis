"""Validate measurement parsing and occupancy bins without timing assertions."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
spec=importlib.util.spec_from_file_location('queue_load',Path(__file__).with_name('queue-load.py'))
load=importlib.util.module_from_spec(spec);spec.loader.exec_module(load)

class QueueTests(unittest.TestCase):
    def test_burst_orders_preserve_nonces_and_cover_the_same_entries(self):
        accounts=[{'id':f'{7-i:02x}'*96} for i in range(8)]
        rotated=load.burst_schedule(accounts,'rotated')
        ordered=load.burst_schedule(accounts,'account')
        self.assertEqual(len(ordered),256)
        self.assertEqual(set(rotated),set(ordered))
        self.assertEqual(ordered,sorted(ordered,key=lambda pair:(accounts[pair[1]]['id'],pair[0])))
        for schedule in [rotated,ordered]:
            for account in range(8):
                self.assertEqual([r for r,a in schedule if a==account],list(range(32)))
    def test_snapshot_rejects_corruption_and_incomplete_frames(self):
        def encoded(payload):
            header=b'AEGISPOOL001'+len(payload).to_bytes(8,'little')+payload
            return header+hashlib.sha384(header).digest()
        with tempfile.TemporaryDirectory() as path:
            home=Path(path);file=home/'pool.bin';good=encoded((3).to_bytes(4,'little')+b'abc')
            file.write_bytes(good);result=load.snapshot(home)
            self.assertEqual(result['transactions'],1);self.assertEqual(result['payload_bytes'],7)
            for bad in [good[:-1],good[:-1]+bytes([good[-1]^1]),encoded(b'\x04\0\0\0abc')]:
                file.write_bytes(bad)
                with self.assertRaises(RuntimeError):load.snapshot(home)
    def test_occupancy_bins_have_exact_boundary_counts(self):
        bins=[load.occupancy_band(n) for n in range(256)]
        self.assertEqual([bins.count(k) for k in ['0-31','32-63','64-127','128-255']],[32,32,64,128])
        for outside in [-1,256]:
            with self.assertRaises(ValueError):load.occupancy_band(outside)
