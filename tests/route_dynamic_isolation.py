#!/usr/bin/env python3
"""Exercise dynamic SRV mappings with real resolver, reload and Worker lifetimes."""

from contextlib import contextmanager
import os
from pathlib import Path
import select
import signal
import socket
import sys

from dns_refresh import DNS
from inbound_proxy import backend_socket, read_exact, require_close, wait_for
from route_isolation import listener
from srv_failover import packet, srv_answer


KINDS = {"target": "SRV target block", "entry": "SRV address entry block"}


class Answers(DNS):
    def respond(self, data):
        if data[12] == len("_minecraft"):
            self.count["srv"] += 1
            return srv_answer(data, "srv.invalid", self.backend, 300)
        return super().respond(data)


@contextmanager
def fixture():
    with backend_socket() as backend, socket.socket() as refused:
        refused.bind(("127.0.0.1", 0))
        targets = [(0, 1, refused.getsockname()[1], "first.invalid"), (1, 1, backend.getsockname()[1], "winner.invalid")]
        with Answers(targets) as dns:
            dns.backup = 1  # Keep both address RRsets warm across reloads.
            yield backend, dns


def direct(server, backend):
    with server.connect() as client:
        data = packet(1, "direct.example")
        client.sendall(data)
        with backend.accept()[0] as upstream:
            upstream.settimeout(4)
            assert read_exact(upstream, len(data)) == data
            upstream.sendall(b"ok")
            assert read_exact(client, 2) == b"ok"


def forwarded(server, backend, client, intent):
    upstream = backend.accept()[0]
    try:
        upstream.settimeout(4)
        prefix = f"PROXY TCP4 127.0.0.1 127.0.0.1 {client.getsockname()[1]} {server.port}\r\n".encode()
        seed = prefix + packet(intent, "winner.invalid", backend.getsockname()[1])
        assert read_exact(upstream, len(seed)) == seed
        upstream.sendall(b"reply")
        assert read_exact(client, 5) == b"reply"
        return upstream
    except BaseException:
        upstream.close()
        raise


def lifetimes(binary):
    with fixture() as (backend, dns), listener(binary, backend.getsockname()[1], dns=dns) as server:
        assert not server.events("dynamic")
        initial = dns.count.copy()
        assert initial["srv"] == 1 and sum(initial.values()) == 5
        os.kill(min(server.helpers), signal.SIGKILL)
        wait_for(lambda: any(pid not in server.helpers for _, pid in server.events("fork")), "replacement resolver")
        assert server.events("dynamic")[-1][0] == "1/1"
        with server.connect() as status:
            status.sendall(packet(1))
            forwarded(server, backend, status, 1).close()
        (server.root / "fail-fork").touch()
        with server.connect() as client:
            client.sendall(packet(2))
            require_close(client)
        with server.connect() as pending:
            pending.sendall(packet(2)[:1])
            direct(server, backend)
            server.settings["log"]["level"] = 2
            assert "Configuration reloaded." in server.reload()
            pending.sendall(packet(2)[1:])
            with forwarded(server, backend, pending, 2) as old:
                assert server.events("dynamic")[-1][0] == "2/2"
                wait_for(lambda: ("target", os.sysconf("SC_PAGE_SIZE")) in server.events("release"), "retired target pool release")
                assert "Configuration file unchanged." in server.reload()
                assert "Local static host table reloaded." in server.reload(invalid=True)
                server.hosts.write_text("127.0.0.1 other.example\n")
                wait_for(lambda: "Local static host table reloaded automatically." in server.log.read_text(), "automatic SRV reload")
                with server.connect() as transfer:
                    (server.root / "hold-child").touch()
                    transfer.sendall(packet(3))
                    wait_for(lambda: server.events("held"), "frozen Worker snapshot")
                    server.settings["proxy"].pop()
                    assert "Configuration reloaded." in server.reload()
                    wait_for(lambda: len(server.events("allocate")) - len(server.events("release")) == 2, "dynamic pool drain")
                    (server.root / "resume-child").touch()
                    with forwarded(server, backend, transfer, 3) as new:
                        pending.sendall(b"old")
                        transfer.sendall(b"new")
                        assert read_exact(old, 3) == b"old" and read_exact(new, 3) == b"new"
        assert dns.count == initial
        assert server.log.read_text().count("attempts: 2, ") == 3


def fatal_log(server, kind):
    server.stopped(os.EX_SOFTWARE)
    log = server.log.read_text()
    assert f"[CRIT] Cannot exclude {KINDS[kind]} from fork: Permission denied." in log, log
    assert f"[CRIT] Cannot roll back {KINDS[kind]} mapping: Device or resource busy." in log, log
    assert "Configuration reloaded." not in log and "Local static host table reloaded" not in log


def failures(binary, kind):
    with fixture() as (backend, dns):
        for fault in ("map", "advice"):
            with listener(binary, backend.getsockname()[1], startup=(kind, fault), dns=dns) as server:
                server.ready()
                direct(server, backend)
                assert not any(name == kind for name, _ in server.events("allocate"))
                assert "Configuration file unchanged." in server.reload()
                assert any(name == kind for name, _ in server.events("allocate"))
                direct(server, backend)
        with listener(binary, startup=(kind, "rollback"), dns=dns) as server:
            fatal_log(server, kind)
            assert not server.events("dynamic")
        for mode in ("changed", "unchanged", "invalid", "automatic"):
            with listener(binary, dns=dns) as server:
                before = server.events("fork")
                if mode == "automatic":
                    server.inject(kind, "rollback")
                    server.hosts.write_text("127.0.0.1 replaced.example\n")
                else:
                    if mode == "changed":
                        server.settings["log"]["level"] = 2
                    server.reload((kind, "rollback"), invalid=mode == "invalid")
                fatal_log(server, kind)
                assert server.events("fork") == before
                assert not select.select([server.notify], [], [], 0)[0], "unpaired reload notification"


def pending_events(binary):
    with fixture() as (backend, dns), listener(binary, dns=dns) as server, server.connect() as client:
        client.sendall(packet(2)[:1])
        before = server.events("fork")
        (server.root / "stop-on-rollback").touch()
        server.inject("entry", "rollback")
        try:
            server.process.send_signal(signal.SIGUSR1)
            assert b"RELOADING=1" in server.notify.recv(512).splitlines()
            pid = server.process.pid
            wait_for(lambda: os.waitpid(pid, os.WNOHANG | os.WUNTRACED)[0] == pid, "listener paused at rollback")
            os.kill(min(server.helpers), signal.SIGKILL)
            client.sendall(packet(2)[1:])
        finally:
            server.process.send_signal(signal.SIGCONT)
        server.ready()
        fatal_log(server, "entry")
        assert server.events("fork") == before


def release_warnings(binary):
    with fixture() as (backend, dns), listener(binary, backend.getsockname()[1], dns=dns) as server:
        for number, kind in enumerate(KINDS, 1):
            server.reload((kind, "release"))
            if number == 1:
                wait_for(lambda: f"Cannot release {KINDS[kind]} mapping (total=1)" in server.log.read_text(), "dynamic mapping release warning")
        direct(server, backend)
        assert server.log.read_text().count("[WARN] Cannot release SRV") == 1
        server.process.terminate()
        server.stopped(0)
        assert "Cannot release SRV address entry block mapping (total=2)" in server.log.read_text()


if __name__ == "__main__":
    executable = str(Path(sys.argv[1]).resolve())
    lifetimes(executable)
    for name in KINDS:
        failures(executable, name)
    pending_events(executable)
    release_warnings(executable)
