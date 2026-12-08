#!/usr/bin/env python3
"""Bounded real-signed workload on owned disposable loopback processes only.

Standard library only. Output directories are private and never overwritten.
Peer proxies count TLS bytes, not HTTP or estimated transaction payload sizes.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import queue
import signal
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def stats(samples):
    require(bool(samples), "empty measurement series")
    values = sorted(samples)
    median = (values[(len(values) - 1) // 2] + values[len(values) // 2]) / 2
    return {"n": len(values), "median": median,
            "p95_nearest_rank": values[max(0, math.ceil(len(values) * .95) - 1)],
            "max": values[-1]}


def sha256(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class Telemetry:
    def __init__(self, root):
        self.labels, self.results = {}, {}
        self.lock = threading.Lock()
        self.sampling = threading.Lock()
        self.stop = threading.Event()
        self.log = open(root / "telemetry.jsonl", "w", encoding="utf-8")
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def add(self, label, pid):
        with self.lock:
            self.labels[pid] = label

    def sample(self):
        with self.sampling:
            with self.lock:
                labels = dict(self.labels)
            rows = []
            try:
                if labels and os.name == "nt":
                    ids = ",".join(str(int(pid)) for pid in labels)
                    command = (f"Get-Process -Id {ids} -ErrorAction SilentlyContinue | "
                               "Select-Object Id,CPU,WorkingSet64,PeakWorkingSet64 | ConvertTo-Json -Compress")
                    proc = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                                          capture_output=True, text=True, timeout=10, check=False)
                    data = json.loads(proc.stdout) if proc.stdout.strip() else []
                    for row in data if isinstance(data, list) else [data]:
                        rows.append((row["Id"], row["CPU"], row["WorkingSet64"], row["PeakWorkingSet64"]))
                elif platform.system() == "Linux":
                    ticks = os.sysconf("SC_CLK_TCK")
                    for pid in labels:
                        try:
                            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
                            cpu = (int(fields[11]) + int(fields[12])) / ticks
                            memory = {}
                            for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                                if line.startswith(("VmRSS:", "VmHWM:")):
                                    key, value = line.split(":", 1)
                                    memory[key] = int(value.split()[0]) * 1024
                            rows.append((pid, cpu, memory.get("VmRSS", 0), memory.get("VmHWM", 0)))
                        except (FileNotFoundError, ProcessLookupError):
                            continue
                else:
                    raise RuntimeError("resource sampling is supported on Windows and Linux")
                for pid, cpu, rss, peak in rows:
                    label = labels.get(pid)
                    if label is None or cpu is None:
                        continue
                    result = self.results.setdefault(label, {"samples": 0, "last_cpu_seconds": 0,
                                                             "peak_rss_bytes": 0})
                    result["samples"] += 1
                    result["last_cpu_seconds"] = max(result["last_cpu_seconds"], cpu)
                    result["peak_rss_bytes"] = max(result["peak_rss_bytes"], rss, peak)
                    self.log.write(json.dumps({"role": label, "cpu_seconds": cpu,
                                               "rss_bytes": rss, "peak_rss_bytes": peak}) + "\n")
                self.log.flush()
            except (OSError, ValueError, subprocess.TimeoutExpired, RuntimeError) as error:
                self.results.setdefault("sampling_errors", []).append(type(error).__name__)

    def run(self):
        while not self.stop.wait(2):
            self.sample()

    def close(self):
        if self.log.closed:
            return
        self.stop.set()
        self.thread.join(timeout=15)
        require(not self.thread.is_alive(), "telemetry sampler did not finish")
        self.sample()
        self.log.close()


class PeerProxy:
    def __init__(self, destination):
        self.destination = destination
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.listener.settimeout(.2)
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.bytes = 0
        self.sockets, self.threads = [], []
        self.acceptor = threading.Thread(target=self.accept, daemon=True)
        self.acceptor.start()

    def accept(self):
        while not self.stop.is_set():
            incoming = None
            try:
                incoming, _ = self.listener.accept()
                outgoing = socket.create_connection(("127.0.0.1", self.destination), timeout=5)
                outgoing.settimeout(None)
                with self.lock:
                    self.sockets.extend([incoming, outgoing])
                for source, target in [(incoming, outgoing), (outgoing, incoming)]:
                    thread = threading.Thread(target=self.pump, args=(source, target), daemon=True)
                    self.threads.append(thread)
                    thread.start()
            except socket.timeout:
                continue
            except OSError:
                if incoming is not None:
                    incoming.close()
                if not self.stop.is_set():
                    time.sleep(.05)

    def pump(self, source, target):
        try:
            while data := source.recv(65536):
                target.sendall(data)
                with self.lock:
                    self.bytes += len(data)
        except OSError:
            pass  # EOF/reset is expected when a duplicate or paused session closes.
        finally:
            try:
                target.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def count(self):
        with self.lock:
            return self.bytes

    def close(self):
        self.stop.set()
        self.listener.close()
        self.acceptor.join(timeout=6)
        with self.lock:
            sockets = list(self.sockets)
        for stream in sockets:
            try:
                stream.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            stream.close()
        for thread in self.threads:
            thread.join(timeout=2)
        require(not self.acceptor.is_alive() and not any(t.is_alive() for t in self.threads),
                "peer proxy did not finish")


class Node:
    def __init__(self, executable, home, label, telemetry, *, startup_timeout=30, owned=None):
        self.home, self.label = home, label
        self.log = open(home.parent / f"{label}.log", "w", encoding="utf-8")
        self.process = subprocess.Popen([str(executable), "--home", str(home), "net", "run",
                                         "--listen", "127.0.0.1:0", "--rpc", "127.0.0.1:0",
                                         "--admin", "127.0.0.1:0"],
                                        stdout=subprocess.PIPE, stderr=self.log, text=True, bufsize=1,
                                        env={k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")})
        # Register before waiting: a resource guard must also own a slow-starting
        # process, not only nodes that have already reached RPC readiness.
        if owned is not None:
            owned.append(self.process)
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        telemetry.add(label, self.process.pid)
        self.lines = queue.Queue()
        self.reader = threading.Thread(target=self.read_lines, daemon=True)
        self.reader.start()
        found = {}
        deadline = time.monotonic() + startup_timeout
        try:
            while len(found) < 3 and time.monotonic() < deadline:
                try:
                    line = self.lines.get(timeout=.2)
                except queue.Empty:
                    require(self.process.poll() is None, "owned node exited during startup")
                    continue
                for key in ["peer_id", "listen", "rpc"]:
                    if line.startswith(key + ": "):
                        found[key] = line.split(": ", 1)[1].strip()
            require(len(found) == 3, "owned node startup deadline exceeded")
            self.peer_id = found["peer_id"]
            require(found["listen"].startswith("127.0.0.1:") and found["rpc"].startswith("127.0.0.1:"),
                    "workload nodes must remain loopback-only")
            self.rpc_port = int(found["rpc"].rsplit(":", 1)[1])
            self.proxy = PeerProxy(int(found["listen"].rsplit(":", 1)[1]))
            self.token = (home / "rpc.token").read_text().strip()
        except BaseException:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait(timeout=10)
            if hasattr(self, "proxy"):
                self.proxy.close()
            self.reader.join(timeout=2)
            self.process.stdout.close()
            self.log.close()
            raise

    def read_lines(self):
        for line in self.process.stdout:
            self.lines.put(line)

    def request(self, method, path, data=None, admin=False, expected=200):
        headers = {"Authorization": "Bearer " + self.token} if admin else {}
        request = urllib.request.Request(f"http://127.0.0.1:{self.rpc_port}{path}",
                                         data=data, headers=headers, method=method)
        try:
            with self.http.open(request, timeout=30) as response:
                status, body = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, body = error.code, error.read()
        require(status == expected, f"{self.label} {method} {path}: HTTP {status}, expected {expected}")
        return body

    def status(self):
        return json.loads(self.request("GET", "/status"))

    def admin(self, route):
        return self.request("POST", "/admin/" + route, b"", admin=True)

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
        self.proxy.close()
        self.reader.join(timeout=2)
        self.process.stdout.close()
        self.log.close()


def wait_status(node, predicate, timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        require(node.process.poll() is None, "owned node exited during measurement")
        status = node.status()
        if predicate(status):
            return status
        time.sleep(.1)
    raise RuntimeError(f"{node.label} state/convergence deadline exceeded")


def pin(nodes):
    for source in nodes:
        for target in nodes:
            if source is target:
                continue
            cert = (target.home / "peer.cert.der").read_bytes().hex()
            body = f"127.0.0.1:{target.proxy.port}\n{target.peer_id}\n{cert}\nhold\n".encode()
            require(source.request("POST", "/admin/seed", body, admin=True).startswith(b"ok"), "pin refused")
    for source in nodes:
        for target in nodes:
            if source is not target:
                cert = (target.home / "peer.cert.der").read_bytes().hex()
                body = f"127.0.0.1:{target.proxy.port}\n{target.peer_id}\n{cert}\n".encode()
                require(source.request("POST", "/admin/seed", body, admin=True).startswith(b"ok"), "dial refused")


def disk_bytes(home):
    # Logical file lengths, not allocated disk space or device write counters.
    return sum(path.stat().st_size for path in home.rglob("*") if path.is_file())


def timed(function):
    start = time.monotonic()
    result = function()
    return result, (time.monotonic() - start) * 1000


def run(args, root):
    executable, fixture_bin = args.node_bin.resolve(), args.fixture_bin.resolve()
    require(executable.is_file() and fixture_bin.is_file(), "build both release binaries first")
    metadata = {"revision": args.revision, "os": platform.system(), "os_release": platform.release(),
                "arch": platform.machine(), "python": platform.python_version(),
                "node_sha256": sha256(executable), "fixture_sha256": sha256(fixture_bin),
                "transfers": args.transfers, "paced_interval_seconds": args.interval_seconds,
                "resource_sampling_interval_seconds": 2}
    metadata["driver_sha256"] = sha256(Path(__file__))
    fixture = root / "fixture"
    telemetry = Telemetry(root)
    nodes = []
    try:
        with open(root / "fixture.log", "w", encoding="utf-8") as log:
            generator = subprocess.Popen([str(fixture_bin), "--output", str(fixture),
                                          "--transfers", str(args.transfers)], stdout=log, stderr=log)
            telemetry.add("fixture", generator.pid)
            try:
                require(generator.wait(timeout=3600) == 0, "fixture generation failed; inspect private log")
            finally:
                if generator.poll() is None:
                    generator.kill()
                    generator.wait(timeout=10)
        inputs = json.loads((fixture / "fixture.json").read_text())
        require(inputs["build_revision"] == args.revision, "fixture build revision mismatch")
        homes = [root / role for role in ["origin", "follower", "late"]]
        for home in homes:
            subprocess.run([str(executable), "--home", str(home), "net", "bootstrap", "--from",
                            str(fixture / "genesis")], check=True, stdout=subprocess.DEVNULL)
        origin = Node(executable, homes[0], "origin", telemetry); nodes.append(origin)
        follower = Node(executable, homes[1], "follower", telemetry); nodes.append(follower)
        for node in nodes:
            require(node.status()["build_revision"] == args.revision, "node build revision mismatch")
        pin(nodes)
        for node in nodes:
            wait_status(node, lambda s: s["peers"] == 1)
        require(origin.request("POST", "/tx", (fixture / "create.tx").read_bytes()).startswith(b"accepted"), "enrollment rejected")
        require(origin.admin("mine").startswith(b"mined"), "enrollment mining failed")
        tip = origin.status()["tip"]
        wait_status(follower, lambda s: s["tip"] == tip)
        before = {node.label: disk_bytes(node.home) for node in nodes}
        transactions = [(fixture / f"transfer-{i:03}.tx").read_bytes() for i in range(args.transfers)]
        origin.request("POST", "/tx", (fixture / "invalid.tx").read_bytes(), expected=422)
        origin.request("POST", "/tx", transactions[1], expected=422)  # nonce gap before the first transfer
        origin.request("POST", "/tx", b"malformed", expected=422)
        burst = min(32, args.transfers - 1)
        submit_ms = []
        started = time.monotonic()
        for tx in transactions[:burst]:
            response, elapsed = timed(lambda tx=tx: origin.request("POST", "/tx", tx))
            require(response.startswith(b"accepted"), "burst admission rejected")
            submit_ms.append(elapsed)
        full = origin.status()
        require(full["mempool_txs"] == burst, "unexpected burst mempool size")
        origin.request("POST", "/tx", transactions[0], expected=422)
        if burst == 32:
            origin.request("POST", "/tx", transactions[32], expected=429)
            require(origin.status()["mempool_txs"] == 32, "quota probe altered mempool")
        response, burst_mine_ms = timed(lambda: origin.admin("mine"))
        require(response.startswith(b"mined"), "burst mining failed")
        burst_seconds = time.monotonic() - started
        require(origin.status()["mempool_txs"] == 0, "mined burst remained pooled")
        tip = origin.status()["tip"]
        wait_status(follower, lambda s: s["tip"] == tip)
        origin.request("POST", "/tx", transactions[0], expected=422)  # spent nonce replay
        follower.admin("pause")
        frozen_height = wait_status(follower, lambda s: s["paused"] and s["peers"] == 0)["height"]
        inclusion_ms, paced_submit_ms = [], []
        started = time.monotonic()
        for tx in transactions[burst:]:
            transfer_start = time.monotonic()
            response, elapsed = timed(lambda tx=tx: origin.request("POST", "/tx", tx))
            require(response.startswith(b"accepted"), "paced admission rejected")
            paced_submit_ms.append(elapsed)
            require(origin.admin("mine").startswith(b"mined"), "paced mining failed")
            inclusion_ms.append((time.monotonic() - transfer_start) * 1000)
            require(origin.status()["mempool_txs"] == 0, "paced transaction remained pooled")
            time.sleep(max(0, args.interval_seconds - (time.monotonic() - transfer_start)))
        paced_seconds = time.monotonic() - started
        require(follower.status()["height"] == frozen_height, "paused follower advanced")
        final = origin.status()
        require(final["height"] == 2 + args.transfers - burst, "unexpected mined height")
        follower.admin("resume")
        _, reconnect_ms = timed(lambda: wait_status(follower, lambda s: s["tip"] == final["tip"] and s["synced"]))
        late = Node(executable, homes[2], "late", telemetry); nodes.append(late)
        require(late.status()["height"] == 0, "fresh follower did not start at genesis")
        require(late.status()["build_revision"] == args.revision, "late node build mismatch")
        before["late"] = disk_bytes(late.home)
        _, genesis_sync_ms = timed(lambda: (pin([origin, late]), wait_status(late, lambda s: s["tip"] == final["tip"] and s["synced"])))
        final_status = {}
        for node in nodes:
            status = wait_status(node, lambda s: s["tip"] == final["tip"])
            require(status["state"] == final["state"], "post-state mismatch")
            require(status["mempool_txs"] == 0 and status["mempool_bytes"] == 0,
                    "converged node retained mined transactions")
            require(status["invalid_blocks"] == 0 and status["peer_violations"] == 0, "honest peer rejected traffic")
            sender = json.loads(node.request("GET", "/account/" + inputs["sender"]))
            recipient = json.loads(node.request("GET", "/account/" + inputs["recipient"]))
            require(int(sender["balance_atomic"]) == inputs["expected_sender_balance"] and sender["nonce"] == inputs["expected_nonce"], "sender state mismatch")
            require(int(recipient["balance_atomic"]) == inputs["expected_recipient_balance"], "recipient state mismatch")
            final_status[node.label] = {key: status[key] for key in ["height", "mempool_txs", "mempool_bytes",
                "invalid_blocks", "peer_violations", "protocol_violations", "timeouts", "tls_errors"]}
        telemetry.close()
        for node in nodes:
            resource = telemetry.results.get(node.label, {})
            require(resource.get("samples", 0) > 0 and resource.get("peak_rss_bytes", 0) > 0,
                    f"resource sampling unavailable for {node.label}")
        result = {"metadata": metadata, "fixture": inputs, "burst": {"transactions": burst,
                  "seconds": burst_seconds, "tx_per_second": burst / burst_seconds,
                  "admission_ms": stats(submit_ms), "mine_rpc_ms": burst_mine_ms,
                  "mempool_high_water_txs": burst, "mempool_high_water_bytes": full["mempool_bytes"],
                  "per_account_quota_probe": burst == 32},
                  "paced": {"transactions": args.transfers - burst, "seconds": paced_seconds,
                  "tx_per_second": (args.transfers - burst) / paced_seconds,
                  "admission_ms": stats(paced_submit_ms), "admission_to_mine_rpc_ms": stats(inclusion_ms)},
                  "reconnect_catchup_ms": reconnect_ms, "genesis_sync_ms": genesis_sync_ms,
                  "peer_tls_bytes_forwarded": sum(n.proxy.count() for n in nodes),
                  "disk": {n.label: {"logical_bytes": disk_bytes(n.home),
                             "growth_bytes": disk_bytes(n.home) - before.get(n.label, 0)} for n in nodes},
                  "final_status": final_status, "resources": dict(telemetry.results),
                  "rejection_checks": {"invalid_signature": True, "nonce_gap": True,
                      "malformed_transaction": True, "duplicate": True, "spent_nonce_replay": True,
                      "per_account_quota": burst == 32},
                  "checks_passed": True}
        return result
    finally:
        try:
            telemetry.close()
        finally:
            errors = []
            for node in reversed(nodes):
                try:
                    node.close()
                except BaseException as error:
                    errors.append(type(error).__name__)
            require(not errors, f"owned process cleanup failed: {errors}")


def main():
    def interrupted(_signum, _frame):
        raise KeyboardInterrupt("workload interrupted; cleaning up owned processes")
    signal.signal(signal.SIGTERM, interrupted)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, interrupted)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-bin", type=Path, required=True)
    parser.add_argument("--fixture-bin", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--transfers", type=int, default=40)
    parser.add_argument("--interval-seconds", type=float, default=8)
    args = parser.parse_args()
    require(4 <= args.transfers <= 128, "transfers must be 4..128")
    require(math.isfinite(args.interval_seconds) and 0 <= args.interval_seconds <= 30, "interval must be 0..30 seconds")
    require(len(args.revision) == 40 and all(c in "0123456789abcdef" for c in args.revision), "supply a full commit ID")
    root = args.output.resolve()
    require(not root.exists(), "refusing to overwrite an existing workload directory")
    root.mkdir(parents=True, mode=0o700)
    try:
        result = run(args, root)
        (root / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps({"checks_passed": True, "revision": args.revision,
                          "transfers": args.transfers,
                          "height": result["final_status"]["origin"]["height"]}))
    except BaseException as error:
        (root / "failure.json").write_text(json.dumps({"checks_passed": False, "error": str(error)}) + "\n")
        raise


if __name__ == "__main__":
    main()
