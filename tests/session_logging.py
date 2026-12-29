#!/usr/bin/env python3
"""Check paired long-session records through the production daemon."""

from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import time
from uuid import UUID

from connection_metrics import enable, finish, workers
from inbound_proxy import backend_socket, endpoint_fields, game_request, read_exact, relay, require_close, wait_for


ACCEPT = re.compile(r"(worker_pid: ([1-9][0-9]*), session: ([0-9a-f-]+)/([1-9][0-9]*)), status: accept, username: U$")
RELAY = re.compile(r", relay_ms: ([0-9]+), bytes_to_client: ([0-9]+), bytes_to_upstream: ([0-9]+)$")
REPORT_TOOL = Path(__file__).resolve().parents[1] / "tools" / "metrics-report.py"


@contextmanager
def game_session(server, backend, intent=2, proxy=b"", forwarded=b""):
    with server.connect() as client:
        endpoint = endpoint_fields("peer" if proxy else "src", "127.0.0.1", client.getsockname()[1])
        request = game_request(intent)
        client.sendall(proxy + request)
        with backend.accept()[0] as upstream:
            upstream.settimeout(4)
            assert read_exact(upstream, len(forwarded) + len(request)) == forwarded + request
            record = wait_for(lambda: next((line for line in server.lines() if f"{endpoint}," in line and ACCEPT.search(line)), None), "session accept")
            identity, pid, instance, sequence = ACCEPT.search(record).groups()
            assert str(UUID(instance)) == instance and UUID(instance).version == 4, record
            assert int(pid) in workers(server), record
            yield client, upstream, record, identity, int(pid), instance, int(sequence)


def process_state(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1][0]
    except (FileNotFoundError, ProcessLookupError):
        return None


def terminal(lines, identity, status):
    def find():
        return [line for line in lines() if identity + ", status: " in line and "status: accept," not in line]

    record, = wait_for(find, status)
    suffix = identity + ", status: " + status
    if status.startswith("disconnect, "):
        stats = RELAY.search(record)
        assert stats, record
        suffix += stats.group()
    assert record.endswith(suffix), record
    return record


def closed_after_reload(binary):
    listen = {"allow_proxy": True}
    header = b"PROXY TCP4 192.0.2.10 192.0.2.20 51234 25565\r\n"
    with backend_socket() as backend, relay(binary, listen, backend.getsockname()[1], pheader=False) as server:
        with game_session(server, backend, intent=3, proxy=header) as (client, upstream, accept, identity, pid, instance, sequence):
            peer = endpoint_fields("peer", "127.0.0.1", client.getsockname()[1])
            source = endpoint_fields("src", "192.0.2.10", 51234)
            prefix = f"{peer}, proxy: accepted_trusted, {source}, type: transfer, "
            assert f"dst: 127.0.0.1, dst_port: {backend.getsockname()[1]}, dst_family: ipv4, dst_candidates: ipv4_only, " in accept, accept
            assert prefix in accept and sequence == 1, accept
            previous = server.log
            destination = previous.with_name("reloaded.log")
            server.settings["log"]["filename"] = str(destination)
            server.settings["proxy"][0]["address"] = "localhost"
            server.reload({"allow_proxy": False})
            archive = previous.with_suffix(".log.1")
            previous.rename(archive)
            previous.touch()

            # Delay the listener's reap past the worker's wall-clock second.
            server.process.send_signal(signal.SIGSTOP)
            try:
                wait_for(lambda: process_state(server.process.pid) == "T", "listener paused before worker exit")
                earliest = int(time.time())
                client.shutdown(socket.SHUT_WR)
                assert upstream.recv(1) == b""
                upstream.shutdown(socket.SHUT_WR)
                assert client.recv(1) == b""
                wait_for(lambda: process_state(pid) == "Z", "worker exited while listener paused")
                latest = int(time.time())
                wait_for(lambda: int(time.time()) > latest, "later log-delivery second")
                assert not previous.read_bytes()
            finally:
                server.process.send_signal(signal.SIGCONT)

            record = terminal(server.lines, identity, "disconnect, reason: closed")
            closed_stats = tuple(map(int, RELAY.search(record).groups()))
            assert closed_stats[1:] == (0, len(game_request(3))), record
            assert f"[INFO] {prefix}" in record, record
            observed = datetime.strptime(record.split("]", 1)[0][1:], "%Y-%m-%d %H:%M:%S UTC%z")
            assert earliest <= observed.timestamp() <= latest, record
            assert accept in archive.read_text().splitlines() and identity not in destination.read_text()

        server.log = destination
        with game_session(server, backend) as (client, upstream, _, next_identity, next_pid, next_instance, next_sequence):
            assert next_instance == instance and next_sequence == sequence + 1
            upstream.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            upstream.close()
            require_close(client)
            ending = "disconnect, reason: error, errno: ECONNRESET, side: upstream, operation: recv, read_eof: false"
            record = terminal(server.lines, next_identity, ending)
            reset_stats = tuple(map(int, RELAY.search(record).groups()))
            assert reset_stats[1:] == (0, len(game_request(2))), record
            assert "[WARN] src: 127.0.0.1," in record and ", type: game, " in record, record
        assert not any("] metrics schema=" in line for line in server.lines())
        analysis = subprocess.run([sys.executable, str(REPORT_TOOL), "--sessions", "--format", "json", str(archive), str(previous), str(destination)],
                                  capture_output=True, text=True, timeout=5)
        assert analysis.returncode == 0, analysis.stderr + analysis.stdout
        report = json.loads(analysis.stdout)
        assert report["counts"]["session_lines"] == 4 and report["counts"]["paired"] == 2, report
        assert report["errors"] == {} and report["warnings"] == {}, report
        observed = {row["session"]: (row["worker_pid"], row["type"], row["end_status"], row["end_reason"], row["errno"]) for row in report["sessions"]}
        assert observed == {f"{instance}/{sequence}": (pid, "transfer", "disconnect", "closed", None),
                            f"{next_instance}/{next_sequence}": (next_pid, "game", "disconnect", "error", "ECONNRESET")}, observed
        paired = {row["session"]: row for row in report["sessions"]}
        numeric, named = paired[f"{instance}/{sequence}"], paired[f"{next_instance}/{next_sequence}"]
        for row, stats in ((numeric, closed_stats), (named, reset_stats)):
            assert (row["relay_ms"], row["bytes_to_client"], row["bytes_to_upstream"]) == stats, row
        assert numeric["dst_candidates"] == "ipv4_only", numeric
        assert (numeric["dst"], numeric["dst_ip"], numeric["dst_family"]) == ("127.0.0.1", "127.0.0.1", "ipv4"), numeric
        assert named["dst_candidates"] == "dual", named
        assert (named["dst"], named["dst_ip"], named["dst_port"], named["dst_family"]) == ("localhost", "127.0.0.1", backend.getsockname()[1], "ipv4"), named
        assert (named["side"], named["operation"], named["read_eof"]) == ("upstream", "recv", False), named
    return instance


def relay_totals(binary):
    incoming = b"PROXY TCP6 ::ffff:c633:6417 ::ffff:cb00:7108 0 25565\r\n"
    outgoing = b"PROXY TCP4 198.51.100.23 203.0.113.8 0 25565\r\n"
    upload, download = b"u" * 20001, b"d" * 33003
    with backend_socket() as backend, relay(binary, {"allow_proxy": True}, backend.getsockname()[1]) as server:
        enable(server)
        start = time.monotonic_ns()
        with game_session(server, backend, proxy=incoming, forwarded=outgoing) as (client, upstream, _, identity, *_):
            # Span multiple relay buffers and keep the relay active for a measurable interval.
            time.sleep(0.02)
            client.sendall(upload)
            client.shutdown(socket.SHUT_WR)
            assert read_exact(upstream, len(upload)) == upload and upstream.recv(1) == b""
            upstream.sendall(download)
            upstream.shutdown(socket.SHUT_WR)
            assert read_exact(client, len(download)) == download and client.recv(1) == b""
            record = terminal(server.lines, identity, "disconnect, reason: closed")
            relay_ms, to_client, to_upstream = map(int, RELAY.search(record).groups())
            assert 20 <= relay_ms <= (time.monotonic_ns() - start) // 1000000, record
            assert to_client == len(download) and to_upstream == len(outgoing) + len(game_request(2)) + len(upload), record
        worker = finish(server)["route", "worker"]
        assert worker["relay_samples"] == 1 and worker["relay_sum_us"] // 1000 == relay_ms, worker
        assert (worker["relay_to_client_bytes"], worker["relay_to_upstream_bytes"]) == (to_client, to_upstream), worker


def signal_exits(binary, previous_instance):
    header = b"PROXY TCP4 192.0.2.10 192.0.2.20 51234 25565\r\n"
    with backend_socket() as backend, relay(binary, {}, backend.getsockname()[1], pheader=False) as server:
        with game_session(server, backend) as (client, _, _, identity, pid, instance, seq):
            assert instance != previous_instance and seq == 1
            direct = "[WARN] " + endpoint_fields("src", "127.0.0.1", client.getsockname()[1]) + ", "
            server.reload({"allow_proxy": True})
            with game_session(server, backend, proxy=header) as (second, upstream, _, second_identity, second_pid, second_instance, second_seq):
                assert second_instance == instance and second_seq == 2
                peer = endpoint_fields("peer", "127.0.0.1", second.getsockname()[1])
                source = endpoint_fields("src", "192.0.2.10", 51234)
                proxied = f"[WARN] {peer}, proxy: accepted_trusted, {source}, "
                os.kill(pid, signal.SIGTERM)
                require_close(client)
                assert direct + identity in terminal(server.lines, identity, "worker_exit, signal: SIGTERM")
                second.sendall(b"still connected")
                assert read_exact(upstream, 15) == b"still connected"
                os.kill(second_pid, signal.SIGKILL)
                require_close(second)
                assert proxied + second_identity in terminal(server.lines, second_identity, "worker_exit, signal: SIGKILL")
        assert not any("] metrics schema=" in line for line in server.lines())


def unresolved_destinations(binary):
    with relay(binary, {}, 25570, pheader=False) as server:
        server.settings["proxy"][0]["address"] = "unavailable.example.."
        server.settings["proxy"].extend((
            {"vhost": "noip.example", "address": "service.example.."},
            {"vhost": "null.example", "address": "", "port": 25570},
        ))
        server.reload({})
        for host in ("game.example", "noip.example", "null.example"):
            with server.connect() as client:
                client.sendall(game_request(2).replace(b"game.example", host.encode("ascii")))
                assert client.recv(1024), "missing resolution failure response"
        report = json.loads(subprocess.check_output([sys.executable, str(REPORT_TOOL), "--sessions", "--format", "json", str(server.log)], timeout=5))
        assert report["end_statuses"] == {"reject_dstnoresolve": 3}, report
        observed = {row["vhost"]: (row["dst"], row["dst_port"], row["dst_ip"], row["dst_family"]) for row in report["sessions"]}
        assert observed == {"game.example": ("unavailable.example..", 25570, None, None),
                            "noip.example": ("service.example..", None, None, None),
                            "null.example": (None, None, None, None)}, observed
        assert all(", dst: , " not in line for line in server.lines())


if __name__ == "__main__":
    signal_exits(sys.argv[1], closed_after_reload(sys.argv[1]))
    relay_totals(sys.argv[1])
    unresolved_destinations(sys.argv[1])
