#!/usr/bin/env python3
"""Check the one-time heap decision in real long-session Workers."""

from contextlib import contextmanager
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
from unittest.mock import patch

from connection_metrics import failed_connect, workers
from inbound_proxy import backend_socket, exchange, game_request, read_exact, relay, require_close, wait_for
from session_logging import game_session, relay_totals, terminal
from srv_failover import exercise as srv_failover


TRACE = Path("worker-trim.trace")


@contextmanager
def allocator(available, threshold, count, **extra):
    def verify(*pids):
        events = {}
        for line in TRACE.read_text().splitlines():
            pid, action, value = line.split()
            events.setdefault(int(pid), []).append((action, int(value)))
        if not threshold:
            assert not events, events
            return
        assert len(events) == count, events
        if pids:
            assert set(events) == set(pids), events
        expected = [("check", available)] + ([("trim", 0)] if available >= threshold else [])
        assert all(calls == expected for calls in events.values()), events

    TRACE.write_text("")
    with patch.dict(os.environ, MCRELAY_TEST_TRIM_FREE=str(available), **extra):
        yield verify
    verify()


def boundaries(binary, threshold, maximum):
    samples = {0, 512 * 1024, 16 * 1024 * 1024, maximum}
    samples.update(v for v in (threshold - 1, threshold, threshold + 1) if 0 <= v <= maximum)
    for available in sorted(samples):
        with allocator(available, threshold, 1) as verify, backend_socket() as backend, relay(binary, {}, backend.getsockname()[1], pheader=False) as server:
            with game_session(server, backend) as (client, upstream, _, identity, pid, *_):
                upstream.sendall(b"response")
                assert read_exact(client, 8) == b"response"
                # The decision must already be complete while the connection is still open.
                verify(pid)
                client.sendall(b"more")
                assert read_exact(upstream, 4) == b"more"
                client.shutdown(socket.SHUT_WR)
                assert upstream.recv(1) == b""
                upstream.shutdown(socket.SHUT_WR)
                assert client.recv(1) == b""
                terminal(server.lines, identity, "disconnect, reason: closed")


def lifecycle(binary, threshold, maximum):
    with allocator(maximum, threshold, 2) as verify, backend_socket() as backend, relay(binary, {}, backend.getsockname()[1], pheader=False) as server:
        pid = server.process.pid
        children = Path(f"/proc/{pid}/task/{pid}/children")
        helpers = set(children.read_text().split())
        os.kill(int(min(helpers)), signal.SIGKILL)
        wait_for(lambda: set(children.read_text().split()) - helpers, "replacement helper")
        with server.connect() as status:
            exchange(status, backend, b"", b"", 1)
        assert not TRACE.read_bytes()
        with game_session(server, backend) as first:
            server.settings["log"]["level"] = 2
            server.reload({})
            with game_session(server, backend, intent=3) as second:
                for client, upstream, *_ in (first, second):
                    upstream.sendall(b"ok")
                    assert read_exact(client, 2) == b"ok"
                verify(first[4], second[4])
        wait_for(lambda: not workers(server), "reap both workers")


def rejected(binary, threshold, maximum):
    with allocator(maximum, threshold, 0, MCRELAY_TEST_TRIM_REWRITE_FAILURE="1"):
        failed_connect(binary, False)
        with backend_socket() as backend, relay(binary, {}, backend.getsockname()[1], pheader=False) as server:
            server.settings["proxy"][0]["rewrite"] = True
            server.reload({})
            with server.connect() as client:
                client.sendall(game_request(2))
                with backend.accept()[0] as upstream:
                    upstream.settimeout(4)
                    require_close(upstream)
                require_close(client)
            wait_for(lambda: not workers(server), "worker rejected during rewrite")
            assert any("status: reject_rewritefailed," in line for line in server.lines())


def main(binary):
    limits = subprocess.check_output([binary, "version"], env=dict(os.environ, MCRELAY_TEST_TRIM_LIMITS="1"), timeout=5)
    threshold, maximum = map(int, limits.split())
    Path("worker-trim.hosts").write_text("127.0.0.1 localhost first.invalid winner.invalid other.invalid\n127.0.0.2 first.invalid\n")
    boundaries(binary, threshold, maximum)
    lifecycle(binary, threshold, maximum)
    rejected(binary, threshold, maximum)
    with allocator(maximum, threshold, 1, MCRELAY_TEST_TRIM_NO_PAGES="1"):
        relay_totals(binary)
    # STATUS and legacy ping stay in the listener. LOGIN, TRANSFER and legacy login each use one Worker even after multiple failed dials.
    for race, version in ((True, 1), (False, 2)):
        with allocator(maximum, threshold, 3):
            srv_failover(binary, race, True, version)


if __name__ == "__main__":
    executable = str(Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="mrs-worker-trim-") as directory:
        os.chdir(directory)
        main(executable)
