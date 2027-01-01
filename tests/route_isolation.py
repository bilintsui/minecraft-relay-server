#!/usr/bin/env python3
"""Exercise listener-only route storage across real forks, reloads and rollback failures."""

from collections import Counter
from contextlib import contextmanager, suppress
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile

from inbound_proxy import backend_socket, exchange, game_request, read_exact, require_close, unused_port, wait_for


OBJECTS = {"table": "route table", "activity": "route activity page"}
ALIASES = ["game.example"] + [f"alias-{i}.example" for i in range(4095)]


class Listener:
    def __init__(self, binary, directory, notify, port, aliases, startup, level, dns):
        self.root = Path(directory)
        self.hosts = self.root / "route-isolation.hosts"
        self.hosts.write_text("127.0.0.1 local.example\n")
        self.config = self.root / "config.json"
        self.log = self.root / "access.log"
        self.console = self.root / "console"
        self.trace = self.root / "route.trace"
        self.trace.touch()
        self.verified = False
        self.port = unused_port()
        self.route = {"vhost": aliases, "address": "127.0.0.1", "port": port, "rewrite": False}
        self.settings = {"log": {"filename": str(self.log), "level": level}, "listen": {"address": "127.0.0.1", "port": self.port}, "proxy": [self.route]}
        if dns:
            self.route["vhost"] = "direct.example"
            self.settings["proxy"].append({"vhost": aliases, "address": "srv.invalid", "srv_failover": True, "rewrite": True, "pheader": True})
        self.config.write_text(json.dumps(self.settings))
        self.notify = notify
        notify.bind(str(self.root / "notify"))
        notify.settimeout(10)
        if startup:
            self.inject(*startup)
        env = dict(os.environ, LC_ALL="C", MCRELAY_TEST_ROUTE_ISOLATION="1", NOTIFY_SOCKET=notify.getsockname())
        if dns:
            env["MCRELAY_BENCH_DNS_PORT"] = str(dns.sock.getsockname()[1])
        with self.console.open("w") as output:
            self.process = subprocess.Popen([binary, "run", "-c", str(self.config)], cwd=directory, env=env, start_new_session=True,
                                            stdin=subprocess.DEVNULL, stdout=output, stderr=output)

    def connect(self):
        return socket.create_connection(("127.0.0.1", self.port), timeout=4)

    def events(self, action):
        return [(target, int(value)) for verb, target, value in map(str.split, self.trace.read_text().splitlines()) if verb == action]

    def inject(self, kind, operation):
        if operation == "rollback":
            self.inject(kind, "advice")
        (self.root / f"fail-{kind}-{operation}").touch()

    def ready(self):
        assert b"READY=1" in self.notify.recv(512).splitlines()

    def reload(self, fault=None, *, invalid=False):
        start = self.log.stat().st_size
        self.config.write_text("{" if invalid else json.dumps(self.settings))
        if fault:
            self.inject(*fault)
        self.process.send_signal(signal.SIGUSR1)
        assert b"RELOADING=1" in self.notify.recv(512).splitlines()
        self.ready()
        return self.log.read_bytes()[start:].decode()

    def request(self, backend, intent):
        with self.connect() as client:
            exchange(client, backend, b"", b"", intent)

    def stopped(self, expected):
        assert self.process.wait(timeout=10) == expected, self.console.read_text()
        assert not list(self.root.glob("fail-*")), "fault injection was bypassed"
        assert not self.events("inherited") and not self.events("forbidden"), self.trace.read_text()
        assert Counter(self.events("allocate")) == Counter(self.events("release")), self.trace.read_text()
        self.verified = True


@contextmanager
def listener(binary, port=9, *, aliases="game.example", startup=None, level=3, dns=None):
    with tempfile.TemporaryDirectory(prefix="mrs-route-") as directory, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        server = Listener(binary, directory, notify, port, aliases, startup, level, dns)
        try:
            if not startup:
                server.ready()
                pid = server.process.pid
                server.helpers = set(map(int, Path(f"/proc/{pid}/task/{pid}/children").read_text().split()))
                assert server.helpers
                wait_for(lambda: {child for counts, child in server.events("fork")} == server.helpers, "initial helper fork checks")
                assert all(counts.startswith("1/") and counts != "1/0" for counts, child in server.events("fork"))
            yield server
            if not server.verified:
                server.process.terminate()
                server.stopped(0)
        except Exception:
            print(server.console.read_text()[-2048:], server.trace.read_text()[-1024:], file=sys.stderr)
            raise
        finally:
            if not server.verified:
                # Give the listener a chance to reap its children. The private session also covers a crashed listener.
                if server.process.poll() is None:
                    server.process.terminate()
                    with suppress(subprocess.TimeoutExpired):
                        server.process.wait(timeout=3)
                with suppress(ProcessLookupError):
                    os.killpg(server.process.pid, signal.SIGKILL)
                server.process.wait()


def check_error(log, kind, failure, severity):
    target = OBJECTS[kind]
    action = f"allocate {target}: Cannot allocate memory" if failure == "map" else f"exclude {target} from fork: Permission denied"
    assert f"[{severity}] Cannot {action}" in log, log
    rollback = f"[CRIT] Cannot roll back {target} mapping: Device or resource busy."
    assert log.count(rollback) == int(failure == "rollback"), log


def startup_failures(binary):
    for kind in OBJECTS:
        for failure in ("map", "advice", "rollback"):
            with listener(binary, startup=(kind, failure)) as server:
                server.stopped(os.EX_SOFTWARE)
                check_error(server.log.read_text(), kind, failure, "CRIT")
                assert not server.events("fork")


def reload_failures(binary):
    with backend_socket() as old, backend_socket() as new, listener(binary, old.getsockname()[1]) as server:
        server.route.update(vhost=ALIASES, port=new.getsockname()[1])
        for kind in OBJECTS:
            for failure in ("map", "advice"):
                log = server.reload((kind, failure))
                check_error(log, kind, failure, "WARN")
                assert "Local static host table reloaded." in log and "Configuration reloaded." not in log, log
                server.request(old, 1)
        # The same changed bytes have to be retried after every rejection, including failed socket activation.
        server.settings["listen"]["port"] = new.getsockname()[1]
        log = server.reload()
        assert "Cannot activate candidate listening endpoint" in log and "Local static host table reloaded." in log, log
        server.request(old, 1)
        server.settings["listen"]["port"] = server.port
        assert "Configuration reloaded." in server.reload()
        server.request(new, 1)

    for kind in OBJECTS:
        with listener(binary) as server:
            initial = server.events("fork")
            server.route["vhost"] = ALIASES
            log = server.reload((kind, "rollback"))
            server.stopped(os.EX_SOFTWARE)
            check_error(log, kind, "rollback", "CRIT")
            assert "Local static host table reloaded." not in log and "Configuration reloaded." not in log, log
            assert server.events("fork") == initial


def reuse(binary):
    with backend_socket() as backend, listener(binary, backend.getsockname()[1], aliases=ALIASES) as server:
        initial = server.events("allocate")
        assert sum(kind == "table" for kind, size in initial) == 1 and len(initial) > 2
        # Detect a temporary slot even if the page holding it would have had free space.
        server.inject("activity", "allocate")
        assert "Configuration file unchanged." in server.reload()
        assert "Local static host table reloaded." in server.reload(invalid=True)
        server.hosts.write_text("127.0.0.1 replaced.example\n")
        wait_for(lambda: "Local static host table reloaded automatically." in server.log.read_text(), "automatic hosts reload")
        assert server.events("allocate") == initial and not server.events("release")
        server.request(backend, 1)
        server.settings["log"]["level"] = 2
        assert "Configuration reloaded." in server.reload()
        server.settings["metrics"] = {"interval": 300}
        assert "Configuration reloaded." in server.reload()
        assert [kind for kind, size in server.events("allocate")[len(initial):]] == ["table", "table"]
        assert [kind for kind, size in server.events("release")] == ["table", "table"]
        (server.root / "fail-activity-allocate").unlink()
        server.request(backend, 2)


def workers(binary):
    with backend_socket() as old, backend_socket() as new, listener(binary, old.getsockname()[1], aliases=ALIASES) as server:
        os.kill(min(server.helpers), signal.SIGKILL)
        wait_for(lambda: any(child not in server.helpers for counts, child in server.events("fork")), "replacement helper fork check")
        # An accepted but unfinished LOGIN pins the old generation. A later STATUS confirms admission.
        with server.connect() as pending:
            login = game_request(2)
            pending.sendall(login[:1])
            server.request(old, 1)
            server.route.update(vhost="game.example", port=new.getsockname()[1])
            assert "Configuration reloaded." in server.reload()
            server.request(new, 1)
            pending.sendall(login[1:])
            with old.accept()[0] as upstream:
                upstream.settimeout(4)
                assert read_exact(upstream, len(login)) == login
                assert server.events("fork")[-1][0].startswith("2/")
                wait_for(lambda: any(kind == "table" for kind, size in server.events("release")), "retired table release")
                # The old worker retains a single obsolete slot on a separate activity page.
                server.request(new, 3)
                assert server.events("fork")[-1][0] == "1/2"
                upstream.sendall(b"old")
                assert read_exact(pending, 3) == b"old"
        wait_for(lambda: len(server.events("allocate")) - len(server.events("release")) == 2, "obsolete page release on reap")
        (server.root / "fail-fork").touch()
        with server.connect() as client:
            client.sendall(game_request(2))
            require_close(client)
        server.request(new, 2)
        assert server.events("fork")[-1][0] == "1/1"


def release_warnings(binary):
    with listener(binary, aliases=ALIASES) as server:
        server.route["vhost"] = "game.example"
        assert "Configuration reloaded." in server.reload(("activity", "release"))
        first = "[WARN] Cannot release route activity page mapping (total=1): Device or resource busy"
        wait_for(lambda: first in server.log.read_text(), "activity release warning with Metrics off")
        server.settings["log"]["level"] = 2
        assert "Configuration reloaded." in server.reload(("table", "release"))
        assert "Configuration file unchanged." in server.reload()
        assert server.log.read_text().count("[WARN] Cannot release route") == 1
        server.process.terminate()
        server.stopped(0)
        assert "[WARN] Cannot release route table mapping (total=2): Device or resource busy" in server.log.read_text()
    with listener(binary, level=0) as server:
        server.route["port"] = 10
        server.reload(("table", "release"))
        server.process.terminate()
        server.stopped(0)
        assert "[WARN]" not in server.log.read_text()


if __name__ == "__main__":
    executable = str(Path(sys.argv[1]).resolve())
    startup_failures(executable)
    reload_failures(executable)
    reuse(executable)
    workers(executable)
    release_warnings(executable)
