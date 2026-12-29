#!/usr/bin/env python3
"""Check SRV target changes on listener and worker sockets with real loopback peers."""

from contextlib import ExitStack
import os
from pathlib import Path
import select
import socket
import struct
import sys
import time
from unittest.mock import patch

from connection_metrics import finish, workers
from dns_refresh import DNS, host_file, reload_hosts, wire_name
from inbound_proxy import backend_socket, read_exact, relay, require_close, wait_for
from proxy_v2 import tcp


def srv_answer(data, owner, targets, ttl):
    question = wire_name("_minecraft._tcp." + owner) + struct.pack("!HH", 33, 1)
    assert data[12:].startswith(question)
    answers = bytearray()
    for priority, weight, port, name in targets:
        payload = struct.pack("!HHH", priority, weight, port) + wire_name(name)
        answers.extend(b"\xc0\x0c" + struct.pack("!HHIH", 33, 1, ttl, len(payload)) + payload)
    return data[:2] + struct.pack("!5H", 0x8580, 1, len(targets), 0, 0) + question + answers


class Targets(DNS):
    def respond(self, data):
        self.count["srv"] += 1
        return srv_answer(data, "srv.invalid", self.backend, 300)


class ReloadDNS(DNS):
    def __init__(self, targets):
        super().__init__(targets)
        self.held = []

    def reply(self, data, addr):
        if data[12:].startswith(wire_name("_minecraft._tcp.srv.invalid")):
            self.count["srv"] += 1
            self.sock.sendto(srv_answer(data, "srv.invalid", self.backend, 300), addr)
            return
        response = self.respond(data)
        query = struct.unpack_from("!H", data, data.index(0, 12) + 1)[0]
        if self.count["cold.invalid", query] == 2:
            self.held.append((response, addr))
        else:
            self.sock.sendto(response, addr)


class WindowDNS(DNS):
    def __init__(self, port, retain):
        super().__init__(port)
        self.held = None
        self.held_name = "zero.invalid" if retain else "hold.invalid"
        self.replacement = [5, 6, 7, 8] + ([4] if retain else [])

    def reply(self, data, addr):
        for owner in ("wait.invalid", "srv.invalid"):
            if not data[12:].startswith(wire_name("_minecraft._tcp." + owner)):
                continue
            self.count[owner, 33] += 1
            first = owner == "srv.invalid" and self.count[owner, 33] == 1
            if first:
                self.expires = time.monotonic() + 7
            indices = range(1, 9) if first else self.replacement
            backups = [self.held_name] if owner == "wait.invalid" else [f"b{i}.invalid" for i in indices]
            targets = [(i, 1, self.backend, name) for i, name in enumerate(["winner.invalid"] + backups)]
            self.sock.sendto(srv_answer(data, owner, targets, 7 if first else 60), addr)
            return
        response = self.respond(data)
        if data[12:].startswith(wire_name(self.held_name)) and self.count[self.held_name, 1] == 2 and self.held is None:
            # Hold one helper without blocking the interactive SRV query on the other.
            self.held = response, addr
        else:
            self.sock.sendto(response, addr)


def packet(intent, host="game.example", port=25565):
    if intent in ("ping", "login"):
        address = struct.pack("!H", len(host)) + host.encode("utf-16-be") + struct.pack("!I", port)
        if intent == "ping":
            return b"\xfe\x01\xfa\0\x0b" + "MC|PingHost".encode("utf-16-be") + struct.pack("!HB", len(address) + 1, 74) + address
        return b"\x02\x4a\0\x01\0U" + address
    handshake = b"\0\x2f" + bytes([len(host)]) + host.encode() + struct.pack("!HB", port, intent)
    second = b"\x01\0" if intent == 1 else b"\x06\0\x01Uxyz"
    return bytes([len(handshake)]) + handshake + second


def forward(server, winner, intent, rewrite, version, attempts):
    port = winner.getsockname()[1]
    with server.connect() as client:
        source = client.getsockname()[1]
        prefix = b""
        if version == 1:
            prefix = f"PROXY TCP4 127.0.0.1 127.0.0.1 {source} {server.port}\r\n".encode()
        elif version == 2:
            prefix = tcp("127.0.0.1", "127.0.0.1", source, server.port)
        client.sendall(packet(intent) + b"tail")
        with winner.accept()[0] as upstream:
            upstream.settimeout(4)
            client.sendall(b"later")
            expected = prefix + (packet(intent, "winner.invalid", port) if rewrite else packet(intent)) + b"taillater"
            actual = read_exact(upstream, len(expected))
            assert actual == expected, (actual, expected)
            upstream.sendall(b"response")
            assert read_exact(client, 8) == b"response"
            client.shutdown(socket.SHUT_WR)
            assert upstream.recv(1) == b""
            upstream.shutdown(socket.SHUT_WR)
            assert client.recv(1) == b""
        wait_for(lambda: not workers(server), "worker completion")
        decision = next(s for s in reversed(server.lines()) if "status: accept" in s)
        assert f"dst: winner.invalid, dst_port: {port}, dst_ip: 127.0.0.1, dst_family: ipv4, dst_candidates: ipv4_only, attempts: {attempts}, " in decision, decision
        assert ", srv_targets: 3," in decision, decision


def exercise(binary, race, rewrite, version):
    with ExitStack() as stack:
        ports = []
        for _ in range(2):
            bound = stack.enter_context(socket.socket())
            bound.bind(("0.0.0.0", 0))
            ports.append(bound.getsockname()[1])
        winner = stack.enter_context(backend_socket())
        unused = stack.enter_context(backend_socket())
        # Priority overrides weight. Two ports share both addresses, and a duplicate RR must not add an attempt.
        targets = [(3, 99, unused.getsockname()[1], "other.invalid"), (2, 1, winner.getsockname()[1], "winner.invalid"),
                   (1, 1, ports[1], "first.invalid"), (1, 2, ports[0], "first.invalid"), (1, 1, ports[0], "first.invalid")]
        dns = stack.enter_context(Targets(targets))
        stack.enter_context(patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1])))
        server = stack.enter_context(relay(binary, {}, pheader=False))
        route = {"vhost": "game.example", "address": "srv.invalid", "happy_eyeballs": race, "rewrite": rewrite, "pheader": bool(version)}
        if version:
            route["pheader_version"] = version
        server.settings["proxy"] = [route]
        server.settings["metrics"] = {"interval": 300}
        server.reload({})
        # The default still stops after the first target, even with a warm working alternative.
        with server.connect() as client:
            client.sendall(packet(1))
            assert client.recv(2048)
        decision = next(s for s in server.lines() if "status: reject_dstnoconnect" in s)
        assert "srv_targets" not in decision and f"dst: first.invalid, dst_port: {ports[0]}," in decision, decision
        assert f"attempts: {2 if race else 1}," in decision, decision
        route["srv_failover"] = True
        server.reload({})
        route["srv_failover"] = 1
        server.reload({}, error=("proxy[0].srv_failover", "a boolean"))
        # The failed reload must leave the enabled route and its target set intact.
        attempts = 5 if race else 3
        for intent in (1, 2, 3, "ping", "login"):
            forward(server, winner, intent, rewrite, version, attempts)
        assert not select.select([unused], [], [], 0)[0]
        assert dns.count["srv"] == 1, dns.count
        rows = finish(server)
        for mode, count in (("short", 2), ("worker", 3)):
            stats = rows["route", mode]
            assert stats["connect_ipv4_ok"] == stats["dial_fallback_ok"] == count, stats
            assert stats["connect_ipv4_refused"] == count * (attempts - 1) + ((2 if race else 1) if mode == "short" else 0), stats
            timing = next(line for line in reversed(server.lines()) if "name=route_ms" in line and f"request_mode={mode}" in line)
            assert f"srv_failover_started={count} srv_failover_ok={count} srv_failover_unavailable=0 srv_failover_limited=0" in timing, timing
        listener = rows["listener", None]
        assert listener["worker_reports_received_total"] == 3 and listener["worker_reports_invalid_total"] == 0, listener


def committed_winner(binary):
    # Metrics off. Losing the first connected upstream must never replay the request on another target.
    with backend_socket() as first, backend_socket() as spare:
        targets = [(1, 1, first.getsockname()[1], "winner.invalid"), (2, 1, spare.getsockname()[1], "other.invalid")]
        with Targets(targets) as dns, patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1])), relay(binary, {}) as server:
            server.settings["proxy"] = [{"vhost": "game.example", "address": "srv.invalid", "srv_failover": True, "rewrite": False}]
            server.reload({})
            for intent in (1, 2, 3):
                with server.connect() as client:
                    request = packet(intent)
                    client.sendall(request)
                    with first.accept()[0] as upstream:
                        upstream.settimeout(4)
                        assert read_exact(upstream, len(request)) == request
                    require_close(client)
                wait_for(lambda: not workers(server), "closed winner")
            assert not select.select([spare], [], [], 0)[0]
            assert sum("status: accept" in line and "srv_targets: 1," in line for line in server.lines()) == 3


def exhausted(binary):
    with socket.socket() as primary, socket.socket() as second:
        primary.bind(("127.0.0.1", 0))
        second.bind(("127.0.0.1", 0))
        port = primary.getsockname()[1]
        targets = [(1, 1, port, "winner.invalid"), (2, 1, second.getsockname()[1], "other.invalid")]
        with Targets(targets) as dns, patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1])), relay(binary, {}) as server:
            server.settings["proxy"] = [{"vhost": "game.example", "address": "srv.invalid", "srv_failover": True}]
            server.reload({})
            for intent in (1, 2):
                with server.connect() as client:
                    client.sendall(packet(intent))
                    assert client.recv(2048)
                wait_for(lambda: not workers(server), "exhausted targets")
            decisions = [s for s in server.lines() if "status: reject_dstnoconnect" in s]
            assert len(decisions) == 2 and all(f"dst: winner.invalid, dst_port: {port}," in s and "attempts: 2," in s and "srv_targets: 2," in s for s in decisions), decisions


def reload_order(binary, hosts):
    with socket.socket() as refused, backend_socket() as winner:
        refused.bind(("127.0.0.1", 0))
        targets = [(1, 1, refused.getsockname()[1], "cold.invalid"), (2, 1, winner.getsockname()[1], "winner.invalid")]
        with ReloadDNS(targets) as dns, patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1])), relay(binary, {}) as server:
            route = {"vhost": "game.example", "address": "srv.invalid", "rewrite": False, "srv_failover": True}
            server.settings["proxy"] = [route]
            server.reload({})
            wait_for(lambda: len(dns.count) == 3, "SRV and primary addresses")
            reload_hosts(server, hosts, hosts.read_text() + "127.0.0.1 reload.invalid\n")
            time.sleep(2.2)  # Only the primary address pair expires. Keep its SRV owner warm across both replacements.
            request = packet(1)
            with server.connect() as old:
                old.sendall(request)
                wait_for(lambda: len(dns.held) == 2, "old generation waiting for cold primary")
                route["srv_failover"] = False
                server.reload({})
                for reply, addr in dns.held:
                    dns.sock.sendto(reply, addr)
                with winner.accept()[0] as backend:
                    backend.settimeout(4)
                    assert read_exact(backend, len(request)) == request
                    backend.sendall(b"ok")
                    assert read_exact(old, 2) == b"ok"
            with server.connect() as new:
                new.sendall(request)
                assert new.recv(2048)
            decisions = [line for line in server.lines() if "status: accept" in line or "status: reject_dstnoconnect" in line]
            assert len(decisions) == 2 and "srv_targets: 2," in decisions[0] and "srv_targets:" not in decisions[1] and "reject_dstnoconnect" in decisions[1], decisions
            assert dns.count["srv"] == 1, dns.count


def replacement_window(binary, retain):
    with backend_socket() as backend, WindowDNS(backend.getsockname()[1], retain) as dns, patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1])), relay(binary, {}) as server:
        def status(host):
            with server.connect() as client:
                request = packet(1, host)
                client.sendall(request)
                with backend.accept()[0] as upstream:
                    upstream.settimeout(4)
                    assert read_exact(upstream, len(request)) == request
                    upstream.sendall(b"ok")
                    assert read_exact(client, 2) == b"ok"

        server.settings["metrics"] = {"interval": 1}
        server.settings["proxy"] = [
            {"vhost": "wait.example", "address": "wait.invalid", "srv_failover": True, "rewrite": False},
            {"vhost": "game.example", "address": "srv.invalid", "srv_failover": True, "rewrite": False},
        ]
        server.reload({})
        # The primary is in hosts. Prewarm all eight backups so replacement cannot trigger first-time address prewarming.
        wait_for(lambda: len(dns.count) == 20, "two SRV owners and nine backup address pairs")
        time.sleep(max(0, dns.expires - 1 - time.monotonic()))  # Address TTLs and the five-second refresh floor have elapsed.
        status("wait.example")
        wait_for(lambda: dns.held, "independent refresh in flight")
        status("game.example")  # Reserve b1 through b4 behind the blocked lookup.
        assert dns.count["srv.invalid", 33] == 1, dns.count
        time.sleep(max(0, dns.expires + 0.2 - time.monotonic()))
        status("game.example")  # Refill the window before any later client arrives.
        assert dns.count["srv.invalid", 33] == 2, dns.count
        dns.sock.sendto(*dns.held)
        # Keeping b4 at the end of the new order must preserve its reservation ahead of b8.
        expected = {4, 5, 6, 7} if retain else {5, 6, 7, 8}
        wait_for(lambda: all(dns.count[f"b{i}.invalid", q] == 2 for i in expected for q in (1, 28)), "new backup window on SRV completion")
        # Wait for both owners to drain so a fifth queued name cannot escape the count check.
        wait_for(lambda: any(" interests_refresh_current=0 " in line and " refresh_pending_current=0 " in line and " refresh_completed_total=10 refresh_failed_total=0" in line
                             for line in server.lines()), "two independent and eight replacement lookups complete")
        for i in range(1, 9):
            assert all(dns.count[f"b{i}.invalid", q] == 1 + (i in expected) for q in (1, 28)), dns.count
        if retain:
            # The held backup returned TTL zero for A and AAAA. Without periodic demand neither should retry after the first 5–6 s window.
            time.sleep(6.3)
            assert all(" refresh_transient_current=0" in line for line in server.lines() if " scope=supervisor " in line)
        assert all(dns.count[dns.held_name, q] == 2 for q in (1, 28)), dns.count
        if retain:
            status("wait.example")
            wait_for(lambda: all(dns.count[dns.held_name, q] == 3 for q in (1, 28)), "fresh demand after the passive cooldown")


if __name__ == "__main__":
    with host_file(Path(sys.argv[2])) as hosts:
        hosts.write_text("127.0.0.1 localhost first.invalid winner.invalid other.invalid\n127.0.0.2 first.invalid\n")
        exercise(sys.argv[1], False, False, 0)
        exercise(sys.argv[1], True, True, 1)
        exercise(sys.argv[1], False, True, 2)
        committed_winner(sys.argv[1])
        exhausted(sys.argv[1])
        reload_order(sys.argv[1], hosts)
        replacement_window(sys.argv[1], False)
        replacement_window(sys.argv[1], True)
