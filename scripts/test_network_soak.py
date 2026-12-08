"""Resource-policy boundaries and actual owned-process termination."""
import copy
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace

spec=importlib.util.spec_from_file_location('soak',Path(__file__).with_name('network-soak.py'))
soak=importlib.util.module_from_spec(spec)
spec.loader.exec_module(soak)


class SoakTests(unittest.TestCase):
    def test_each_budget_and_equal_boundaries(self):
        limits={'wall_seconds':10,'logical_bytes':20,'tls_bytes':30,'free_bytes':40,
                'rss_bytes':50,'node_cpu_seconds':60,'fixture_cpu_seconds':70}
        resources={'origin':{'peak_rss_bytes':50,'last_cpu_seconds':60},
                   'fixture':{'peak_rss_bytes':50,'last_cpu_seconds':70}}
        self.assertIsNone(soak.exceeded(resources,10,20,30,40,limits))
        for args in [(11,20,30,40),(10,21,30,40),(10,20,31,40),(10,20,30,39)]:
            self.assertIsNotNone(soak.exceeded(resources,*args,limits))
        for role,field in [('origin','peak_rss_bytes'),('origin','last_cpu_seconds'),
                           ('fixture','last_cpu_seconds')]:
            over=copy.deepcopy(resources)
            over[role][field]+=1
            self.assertIsNotNone(soak.exceeded(over,10,20,30,40,limits))

    def test_monitor_kills_owned_process_and_leaves_other_process_running(self):
        class Samples:
            results={'origin':{'peak_rss_bytes':513*1024**2,'last_cpu_seconds':0}}
        children=[]
        guard=None
        try:
            for _ in range(2):
                children.append(subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']))
            with tempfile.TemporaryDirectory() as root:
                guard=soak.Guard(Path(root),Samples(),children[:1],[])
                deadline=time.monotonic()+10
                while children[0].poll() is None and time.monotonic()<deadline:
                    time.sleep(.05)
                self.assertIsNotNone(children[0].poll())
                self.assertIsNone(children[1].poll())
                self.assertEqual(guard.reason,'origin RSS')
                with self.assertRaisesRegex(RuntimeError,'resource stop'):
                    guard.check()
                guard.close()
                # A monitor snapshot may still contain a deliberately stopped
                # node. Mark the process before termination to avoid that race.
                Samples.results={}
                node=SimpleNamespace(process=children[1],proxy=SimpleNamespace(count=lambda:0))
                guard=soak.Guard(Path(root),Samples(),children[1:],[node])
                guard.expected_exits.add(children[1])
                children[1].terminate();children[1].wait(timeout=5)
                time.sleep(2.3)
                guard.check()
                self.assertIsNone(guard.reason)
                guard.close()
        finally:
            if guard:
                guard.close()
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=5)


if __name__=='__main__':
    unittest.main()
