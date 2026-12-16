#!/usr/bin/env python3
"""Exercise both real event loops with a refused or pending preferred address."""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import resource
import socket
import struct
import sys
import time

from connection_metrics import enable, finish, workers
from inbound_proxy import game_request, read_exact, relay, wait_for


@contextmanager
def endpoints():
    # Keep ownership of refused endpoints. The resolver supplies both localhost families.
    for _ in range(20):
        with socket.socket(socket.AF_INET6) as v6, socket.socket() as v4:
            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            v6.bind(("::1", 0))
            port = v6.getsockname()[1]
            try:
                v4.bind(("127.0.0.1", port))
            except OSError:
                continue
            v6.settimeout(4)
            yield v4, v6, port
            return
    raise AssertionError("no common loopback port")


def exchange(server, intent, backend=None):
    with server.connect() as client:
        client.sendall(game_request(intent))
        if backend is None:
            assert client.recv(2048)
        else:
            with backend.accept()[0] as upstream:
                upstream.settimeout(4)
                header = b""
                while not header.endswith(b"\r\n") and len(header) < 107:
                    header += read_exact(upstream, 1)
                assert header.startswith(b"PROXY TCP4 127.0.0.1 127.0.0.1 "), header
                frame = read_exact(upstream, read_exact(upstream, 1)[0])
                assert frame == b"\x00\x2f\x09localhost" + backend.getsockname()[1].to_bytes(2, "big") + bytes([intent]), frame
                second = b"\x01\x00" if intent == 1 else b"\x03\x00\x01U"
                assert read_exact(upstream, len(second)) == second
                upstream.sendall(b"ok")
                assert read_exact(client, 2) == b"ok"
                client.shutdown(socket.SHUT_WR)
                assert upstream.recv(1) == b""
    wait_for(lambda: not workers(server), "reap worker")


def exercise(binary, pending):
    with endpoints() as (_, v6, port), relay(binary, {}, port) as server:
        route = server.settings["proxy"][0]
        route.update(address="localhost", rewrite=True)
        enable(server)
        if not pending:
            for intent in (1, 2):
                exchange(server, intent)
            route["happy_eyeballs"] = False
            server.reload({})
            v6.listen()
            for intent in (1, 2):
                exchange(server, intent)
            route["happy_eyeballs"] = True
            server.reload({})
            route["happy_eyeballs"] = "invalid"
            server.reload({}, error=("proxy[0].happy_eyeballs", "a boolean"))
        else:
            v6.listen()
        for intent in (1, 2, 3):
            exchange(server, intent, v6)
        rows = finish(server)
        accepted = [s for s in server.lines() if "status: accept" in s]
        assert len(accepted) == 3, accepted
        for line in accepted:
            match = re.search(r"dst_ip: ::1, dst_family: ipv6, dst_candidates: dual, attempts: 2, connect_ms: (\d+), ", line)
            assert match and int(match[1]) >= (250 if pending else 10), line
        failed = [s for s in server.lines() if "status: reject_dstnoconnect" in s]
        assert len(failed) == (0 if pending else 4), failed
        for line, count in zip(failed, [2, 2, 1, 1]):
            assert f"dst_ip: 127.0.0.1, dst_family: ipv4, dst_candidates: dual, attempts: {count}, connect_ms:" in line, line
        for mode, wins in (("short", 1), ("worker", 2)):
            row = rows["route", mode]
            assert row["selected_ipv4"] == row["connect_ipv4_samples"] == wins + (0 if pending else 2), row
            assert row["selected_ipv6"] == row["dial_budget_limited"] == 0, row
            assert row["dial_multiple"] == wins + (0 if pending else 1), row
            assert row["dial_fallback_ok"] == row["connect_ipv6_ok"] == row["relay_closed"] == wins, row
            assert row["connect_ipv4_cancelled"] == (wins if pending else 0), row
            assert row["connect_ipv4_refused"] == (0 if pending else wins + 2), row
            assert row["connect_ipv6_refused"] == (0 if pending else 1), row


def sockets(pid):
    result = set()
    for path in Path(f"/proc/{pid}/fd").iterdir():
        try:
            name = os.readlink(path)
        except FileNotFoundError:
            continue
        if name.startswith("socket:"):
            result.add(name)
    return result


def no_extra_slot(binary):
    # Leave room for the report channel and one client, but no parallel STATUS socket.
    original = resource.getrlimit(resource.RLIMIT_NOFILE)
    with endpoints() as (_, v6, port):
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (21, original[1]))
            with relay(binary, {}, port, pheader=False) as server:
                resource.setrlimit(resource.RLIMIT_NOFILE, original)
                server.settings["proxy"][0].update(address="localhost")
                enable(server)
                v6.listen()
                with server.connect() as client:
                    client.sendall(game_request(1))
                    time.sleep(0.5)
                    rows = finish(server)
                row = rows["route", "short"]
                assert rows["listener", None]["connection_limit"] == 1
                assert row["connect_ipv4_cancelled"] == row["dial_budget_limited"] == 1, row
                assert row["dial_multiple"] == row["connect_ipv6_samples"] == 0, row
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, original)


def cancel_and_stop(binary):
    with endpoints() as (_, v6, port), relay(binary, {}, port, pheader=False) as server:
        server.settings["proxy"][0].update(address="localhost")
        enable(server)
        v6.listen()
        pid = server.process.pid
        before = sockets(pid)
        with server.connect() as status, server.connect() as login:
            status.sendall(game_request(1))
            # Both clients plus the two ends of the simulated pending socket.
            wait_for(lambda: len(sockets(pid) - before) >= 4, "pending STATUS")
            login.sendall(game_request(2))
            worker = wait_for(lambda: next(iter(workers(server)), None), "pending LOGIN")
            wait_for(lambda: not (sockets(worker) & (sockets(pid) - before)), "inherited dial descriptors")
            login.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            login.close()
            wait_for(lambda: not workers(server), "cancel pending LOGIN")
            rows = finish(server)
            for mode in ("short", "worker"):
                row = rows["route", mode]
                assert row["connect_ipv4_cancelled"] == 1 and row["dial_multiple"] == row["connect_ipv6_samples"] == 0, row
            assert rows["listener", None]["worker_reports_invalid_total"] == 0


if __name__ == "__main__":
    exercise(sys.argv[1], False)
    os.environ["MCRELAY_TEST_CONNECT_PENDING"] = "ipv4"
    exercise(sys.argv[2], True)
    cancel_and_stop(sys.argv[2])
    no_extra_slot(sys.argv[2])
