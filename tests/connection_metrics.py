#!/usr/bin/env python3
"""Check the connection results emitted by a real listener and its workers."""

import json
import os
from pathlib import Path
import resource
import signal
import socket
import subprocess
import sys

from inbound_proxy import backend_socket, endpoint_fields, game_request, read_exact, relay, require_close, wait_for


def enable(server):
    server.settings["metrics"] = {"interval": 300}
    server.reload({})


def finish(server):
    server.stop()
    rows = [dict(t.split("=", 1) for t in line.split("] metrics ", 1)[1].split()) for line in server.lines() if "] metrics schema=1 " in line]
    assert len(rows) == 96 and rows[48]["reason"] == "shutdown"
    reporter = Path(__file__).resolve().parents[1] / "tools" / "metrics-report.py"
    report = json.loads(subprocess.check_output([sys.executable, "-B", str(reporter), "--format", "json", str(server.log)], timeout=10))
    assert report["ok"] and not report["warnings"]
    instance, = report["instances"]
    delta = instance["counter_deltas"]
    for start, end in zip(rows[:48], rows[48:]):
        if start["family"] == "route":
            for key in ("connect_ipv4_ok", "connect_ipv4_refused", "connect_ipv4_timeout", "relay_to_upstream_bytes"):
                assert delta["route/" + end["request_mode"] + "." + key] == int(end[key]) - int(start[key])
    return {(r["family"], r.get("request_mode", r.get("scope"))): {k: int(v) for k, v in r.items() if v.isdecimal()} for r in rows[48:]}


def workers(server):
    pid = server.process.pid
    result = set()
    for child in Path(f"/proc/{pid}/task/{pid}/children").read_text().split():
        try:
            if Path(f"/proc/{child}/comm").read_text().strip() == "worker":
                result.add(int(child))
        except (FileNotFoundError, ProcessLookupError):
            pass
    return result


def completed(binary):
    with backend_socket() as backend, relay(binary, {}, backend.getsockname()[1], pheader=False) as server:
        requests = {}
        for intent in (1, 2):
            request = game_request(intent)
            requests[intent] = len(request)
            with server.connect() as client:
                client.sendall(request)
                with backend.accept()[0] as upstream:
                    upstream.settimeout(4)
                    assert read_exact(upstream, len(request)) == request
                    upstream.sendall(b"response")
                    assert read_exact(client, 8) == b"response"
                    client.shutdown(socket.SHUT_WR)
                    assert upstream.recv(1) == b""
                    upstream.shutdown(socket.SHUT_WR)
                    assert client.recv(1) == b""
        wait_for(lambda: not workers(server), "completed worker reap")
        # Existing Metrics accumulate while output is disabled and survive a reload.
        enable(server)
        rows = finish(server)
        for mode, intent in (("short", 1), ("worker", 2)):
            row = rows["route", mode]
            assert row["connect_ipv4_ok"] == row["connect_ipv4_samples"] == row["relay_closed"] == row["relay_samples"] == 1, row
            assert row["relay_to_client_bytes"] == 8 and row["relay_to_upstream_bytes"] == requests[intent], row
        listener = rows["listener", None]
        assert listener["worker_reports_received_total"] == 1 and listener["worker_reports_missing_total"] == 0


def descriptor_budget(binary):
    # Three client descriptors fit beyond the original reserve of sixteen.
    original = resource.getrlimit(resource.RLIMIT_NOFILE)
    with backend_socket() as backend:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (19, original[1]))
            with relay(binary, {}, backend.getsockname()[1], pheader=False) as server:
                resource.setrlimit(resource.RLIMIT_NOFILE, original)
                enable(server)
                with server.connect() as client:
                    request = game_request(2)
                    client.sendall(request)
                    with backend.accept()[0] as upstream:
                        upstream.settimeout(4)
                        assert read_exact(upstream, len(request)) == request
                wait_for(lambda: not workers(server), "worker without a reporting channel")
                row = finish(server)["listener", None]
                assert row["connection_limit"] == 1 and row["worker_reports_missing_total"] == 1, row
                accepted, = (line for line in server.lines() if "status: accept, username: U" in line)
                identity = accepted.split("worker_pid: ", 1)[1].split(", status:", 1)[0]
                assert ", session: " in identity
                exits = [line for line in server.lines() if "worker_pid: " + identity in line and "status: worker_exit" in line]
                assert len(exits) == 1 and exits[0].endswith(", status: worker_exit, exit_code: 0"), exits
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, original)


def failed_connect(binary, timeout):
    # Keep exclusive ownership of a bound, non-listening endpoint.
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        with relay(binary, {}, reserved.getsockname()[1], pheader=False) as server:
            enable(server)
            for intent in (1, 2):
                with server.connect() as client:
                    client.settimeout(10)
                    client.sendall(game_request(intent))
                    assert client.recv(2048)
            with server.connect() as client:
                client.sendall(game_request(1).replace(b"game.example", b"none.example"))
                assert client.recv(2048)
            wait_for(lambda: not workers(server), "failed worker reap")
            rows = finish(server)
            destination = f"dst: 127.0.0.1, dst_port: {reserved.getsockname()[1]}, dst_family: ipv4, dst_candidates: ipv4_only"
            failures = [line for line in server.lines() if "status: reject_dstnoconnect" in line]
            assert len(failures) == 2 and all(destination + ", attempts: 1, connect_ms: " in line and "dst_ip:" not in line for line in failures), failures
            rejected, = (line for line in server.lines() if "status: reject_dstnoconnect, username: U" in line)
            assert ", worker_pid: " in rejected and ", session: " in rejected
            assert not any("status: worker_exit" in line or "status: disconnect" in line for line in server.lines())
            for mode in ("short", "worker"):
                row = rows["route", mode]
                assert row["connect_ipv4_timeout" if timeout else "connect_ipv4_refused"] == row["connect_ipv4_samples"] == 1, row
                assert row["connect_ipv4_ok"] == row["relay_samples"] == row["relay_to_client_bytes"] == 0, row
            assert rows["route", "short"]["outcome_no_route"] == 1 and rows["route", "short"]["local_replies_sent"] == 2


def silent_setup_abort(binary):
    request = (Path(__file__).resolve().parent / "rawpackets/login/login_1-a1.0.15.bin").read_bytes()
    with relay(binary, {}, level=2) as server:
        enable(server)
        with server.connect() as client:
            client.sendall(request)
            require_close(client)
        wait_for(lambda: not workers(server), "setup abort worker reap")
        listener = finish(server)["listener", None]
        assert listener["worker_spawn_total"] == listener["worker_reports_received_total"] == 1, listener
        assert not any("worker_pid: " in line for line in server.lines())


def interrupted(binary):
    with backend_socket() as backend, relay(binary, {}, backend.getsockname()[1], pheader=False) as server:
        enable(server)
        with server.connect() as client:
            client.sendall(game_request(2))
            with backend.accept()[0]:
                worker, = wait_for(lambda: workers(server), "first live worker")
                os.kill(worker, signal.SIGKILL)
                wait_for(lambda: not workers(server), "killed worker reap")
        with server.connect() as client, server.connect() as short:
            active_source = endpoint_fields("src", "127.0.0.1", client.getsockname()[1]) + ","
            client.sendall(game_request(2))
            with backend.accept()[0] as long_backend:
                assert read_exact(long_backend, len(game_request(2))) == game_request(2)
                short.sendall(game_request(1))
                with backend.accept()[0] as short_backend:
                    assert read_exact(short_backend, len(game_request(1))) == game_request(1)
                    rows = finish(server)
        row = rows["listener", None]
        assert row["worker_reports_missing_total"] == row["worker_reports_unfinished_total"] == 1 and row["worker_reports_received_total"] == 0, row
        assert rows["route", "worker"]["connect_ipv4_ok"] == 0 and rows["route", "short"]["relay_interrupted"] == 1
        active_records = [line for line in server.lines() if active_source in line]
        assert len(active_records) == 1 and "status: accept" in active_records[0], active_records


def service_stop(binary):
    with backend_socket() as backend, relay(binary, {}, backend.getsockname()[1], pheader=False) as server:
        enable(server)
        with server.connect() as client:
            request = game_request(2)
            client.sendall(request)
            with backend.accept()[0] as upstream:
                upstream.settimeout(4)
                assert read_exact(upstream, len(request)) == request
                # Deliver TERM to the isolated service processes together, as the shipped units do.
                os.killpg(server.process.pid, signal.SIGTERM)
                assert server.process.wait(timeout=7) == 0
                rows = finish(server)
        listener = rows["listener", None]
        assert listener["worker_spawn_total"] == listener["worker_reports_missing_total"] + listener["worker_reports_unfinished_total"] == 1, listener
        assert listener["worker_reports_received_total"] == listener["worker_reports_invalid_total"] == 0, listener
        worker = rows["route", "worker"]
        assert worker["connect_ipv4_cancelled"] == worker["relay_interrupted"] == worker["relay_samples"] == 0, worker
        exits = [line for line in server.lines() if "status: worker_exit" in line]
        assert len(exits) == listener["worker_reports_missing_total"] and all("[INFO]" in line and line.endswith("signal: SIGTERM") for line in exits), exits
        assert not any("status: disconnect" in line for line in server.lines())


if __name__ == "__main__":
    if sys.argv[2:] == ["timeout"]:
        failed_connect(sys.argv[1], True)
    else:
        completed(sys.argv[1])
        descriptor_budget(sys.argv[1])
        failed_connect(sys.argv[1], False)
        silent_setup_abort(sys.argv[1])
        interrupted(sys.argv[1])
        service_stop(sys.argv[1])
