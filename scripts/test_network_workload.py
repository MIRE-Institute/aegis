"""Focused tests for workload statistics and byte-counting transport."""
import importlib.util
from pathlib import Path
import socket
import threading
import unittest
import sys
import tempfile

spec = importlib.util.spec_from_file_location("workload", Path(__file__).with_name("network-workload.py"))
workload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workload)


class WorkloadTests(unittest.TestCase):
    def test_startup_process_is_owned_even_when_it_exits_before_readiness(self):
        class Samples:
            def add(self,_label,_pid):pass
        owned=[]
        with tempfile.TemporaryDirectory() as path:
            # Python rejects the node-only --home argument and exits immediately.
            with self.assertRaises(RuntimeError):
                workload.Node(Path(sys.executable),Path(path)/'node','early-startup',Samples(),
                              startup_timeout=5,owned=owned)
        self.assertEqual(len(owned),1)
        self.assertIsNotNone(owned[0].poll())

    def test_quantiles_and_empty_samples(self):
        self.assertEqual(workload.stats([4, 1, 3, 2])["median"], 2.5)
        self.assertEqual(workload.stats(list(range(1, 21)))["p95_nearest_rank"], 19)
        with self.assertRaises(RuntimeError):
            workload.stats([])

    def test_proxy_preserves_and_counts_bidirectional_bytes(self):
        payload = bytes(range(256)) * 128
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        errors = []

        def echo():
            try:
                stream, _ = listener.accept()
                with stream:
                    stream.settimeout(5)
                    while data := stream.recv(8192):
                        stream.sendall(data)
            except BaseException as error:
                errors.append(error)

        worker = threading.Thread(target=echo, daemon=True)
        worker.start()
        proxy = workload.PeerProxy(listener.getsockname()[1])
        try:
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as client:
                client.sendall(payload)
                client.shutdown(socket.SHUT_WR)
                received = bytearray()
                while data := client.recv(8192):
                    received.extend(data)
            self.assertEqual(bytes(received), payload)
            worker.join(timeout=5)
            self.assertFalse(worker.is_alive())
            self.assertFalse(errors)
            self.assertEqual(proxy.count(), 2 * len(payload))
        finally:
            proxy.close()
            listener.close()


if __name__ == "__main__":
    unittest.main()
