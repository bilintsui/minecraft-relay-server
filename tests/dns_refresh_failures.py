#!/usr/bin/env python3
"""Exercise idle DNS recovery, prewarm pressure and fatal publication errors."""

import errno
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import sys
import tempfile
import time
from unittest.mock import patch

from dns_refresh import DNS, host_file, wire_name
from inbound_proxy import Relay, backend_socket, exchange, game_request, read_exact, relay, wait_for
from srv_failover import packet, srv_answer


class OwnerDNS(DNS):
    def respond(self, data):
        if not data[12:].startswith(wire_name("_minecraft._tcp.srv.invalid")):
            return super().respond(data)
        self.count["srv"] += 1
        attempt = self.count["srv"]
        target = "first.invalid" if attempt == 1 else "transient.invalid" if attempt == 2 else "second.invalid"
        return srv_answer(data, "srv.invalid", [(1, 1, self.backend, target)], 0 if attempt == 2 else 2)


class OrphanDNS(DNS):
    held = None
    initial_answers = 1
    initial_ttl = 0

    def reply(self, data, addr):
        if not data[12:].startswith(wire_name("_minecraft._tcp.srv.invalid")):
            return super().reply(data, addr)
        self.count["srv"] += 1
        if self.count["srv"] <= self.initial_answers:
            self.sock.sendto(srv_answer(data, "srv.invalid", [(1, 1, self.backend, "first.invalid")], self.initial_ttl), addr)
        else:
            self.held = srv_answer(data, "srv.invalid", [(1, 1, self.backend, "fresh.invalid")], 60), addr


class DelayedAddressDNS(OrphanDNS):
    initial_ttl = 2
    held_address = None

    def reply(self, data, addr):
        if not data[12:].startswith(wire_name("first.invalid") + struct.pack("!H", 1)):
            return super().reply(data, addr)
        answer = bytearray(self.respond(data))
        if self.count["first.invalid", 1] == 1:
            # Expire A before the owner and the negative AAAA so only one helper is busy during reload.
            struct.pack_into("!I", answer, -10, 1)
            self.sock.sendto(answer, addr)
        else:
            self.held_address = answer, addr


class AddressDNS(DNS):
    names = ("alias.invalid", "nx.invalid", "empty.invalid", "nosoa.invalid")

    def respond(self, data):
        answer = super().respond(data)
        name = next(name for name in self.names if data[12:].startswith(wire_name(name)))
        end = 12 + len(wire_name(name)) + 4
        query = struct.unpack_from("!H", data, end - 4)[0]
        attempt = self.count[name, query]
        if name == "alias.invalid":
            if query != 1 or attempt > 2:
                return answer
            # The terminal A has a long lifetime. Only the CNAME limits it to the current consumer.
            target = wire_name("real.invalid")
            records = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 0, len(target)) + target
            records += target + struct.pack("!HHIH4B", 1, 1, 60, 4, 127, 0, 0, 1)
            return data[:2] + struct.pack("!5H", 0x8580, 1, 2, 0, 0) + data[12:end] + records
        if attempt > 1:
            return answer
        # Both NXDOMAIN and NODATA carry a zero SOA minimum. Also exercise NODATA without an SOA.
        flags = 0x8583 if name == "nx.invalid" else 0x8580
        soa = b"\0\0" + struct.pack("!5I", 1, 60, 60, 60, 0)
        authority = b"" if name == "nosoa.invalid" else b"\xc0\x0c" + struct.pack("!HHIH", 6, 1, 60, len(soa)) + soa
        return data[:2] + struct.pack("!5H", flags, 1, 0, bool(authority), 0) + data[12:end] + authority


def wait_refresh(server, entries, transient):
    idle = f" interests_refresh_current=0 refresh_entries_current={entries} refresh_pending_current=0 refresh_backoff_current=0 "
    suffix = f" refresh_failed_total=0 refresh_transient_current={transient}"
    with server.log.open() as rows:
        rows.seek(0, os.SEEK_END)
        wait_for(lambda: any(idle in row and row.rstrip().endswith(suffix) for row in rows), f"{entries} tracked keys with {transient} waiting for rechecks", 9)


def transient_owner(binary):
    with backend_socket() as backend, OwnerDNS(backend.getsockname()[1]) as dns, patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1])), relay(binary, {}) as server:
        server.settings["metrics"] = {"interval": 1}
        server.settings["proxy"] = [{"vhost": "game.example", "address": "srv.invalid", "dns_refresh": "always", "rewrite": False}]
        server.reload({})
        # Observe withdrawal and recovery without waking the route with a client or another reload.
        wait_refresh(server, 3, 0)
        wait_refresh(server, 1, 1)
        assert dns.count["srv"] == 2, dns.count
        wait_refresh(server, 3, 0)
        assert dns.count["srv"] == 3, dns.count
        for query in (1, 28):
            assert dns.count["first.invalid", query] == dns.count["second.invalid", query] == 1, dns.count
            assert not dns.count["transient.invalid", query], dns.count
        with server.connect() as client:
            exchange(client, backend, b"", b"", 1)
        assert any("dst: second.invalid," in line and "status: accept" in line for line in server.lines()), server.lines()


def transient_addresses(binary):
    with backend_socket() as backend, AddressDNS(backend.getsockname()[1]) as dns, patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1])), relay(binary, {}) as server:
        server.settings["metrics"] = {"interval": 1}
        server.settings["dns_refresh"] = {"mode": "always"}
        server.settings["proxy"] = [{"vhost": "game.example" if i == 0 else name, "address": name, "port": dns.backend} for i, name in enumerate(dns.names)]
        server.reload({})
        wait_refresh(server, 8, 7)
        # Demand bypasses the guard. The first client receives another transient A, the next needs a new lookup.
        for attempt in (2, 3):
            with server.connect() as client:
                exchange(client, backend, b"", b"", 1)
            assert dns.count["alias.invalid", 1] == attempt, dns.count
        wait_refresh(server, 8, 6)
        wait_refresh(server, 8, 0)
        assert all(dns.count[name, q] == 2 for name in dns.names[1:] for q in (1, 28)), dns.count


def publish_orphan(server, dns, host="game.example"):
    with server.connect() as client:
        client.sendall(packet(1, host))
        wait_for(lambda: dns.held, "interactive SRV lookup", 2)
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    wait_for(lambda: any(" orphaned_dispatched_current=1 " in row for row in server.lines()), "orphaned SRV query", 2)
    dns.sock.sendto(*dns.held)


def wait_orphan(server):
    wait_for(lambda: any(" qtype=srv " in row and " orphan_response_ok=1 " in row for row in server.lines()), "successful orphan response")


def receive_fresh(server, client, backend):
    ready, _, _ = select.select([backend, client], [], [], 4)
    assert backend in ready, [row for row in server.lines() if "status: " in row]
    with backend.accept()[0] as upstream:
        upstream.settimeout(4)
        request = game_request(1)
        assert read_exact(upstream, len(request)) == request
        upstream.sendall(b"ok")
        assert read_exact(client, 2) == b"ok"
    source = f"src_port: {client.getsockname()[1]},"
    assert any(source in row and "dst: fresh.invalid," in row and "status: accept" in row for row in server.lines()), source


def orphan_owner(binary, mode):
    with backend_socket() as backend, OrphanDNS(backend.getsockname()[1]) as dns, patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1])), relay(binary, {}) as server:
        server.settings["metrics"] = {"interval": 1}
        route = {"vhost": "game.example", "address": "srv.invalid", "rewrite": False}
        server.settings["proxy"] = [route]
        if mode == "active":
            # Trigger the same owner from an untracked alias so game.example stays inactive until its first client.
            server.settings["proxy"].append(dict(route, vhost="alias.example"))
        if mode != "off":
            route["dns_refresh"] = mode
        server.reload({})
        wait_for(lambda: dns.count["srv"] == 1, "initial SRV query")
        if mode == "always":
            wait_refresh(server, 1, 1)
        else:
            wait_for(lambda: any(" qtype=srv " in row and " response_ok=1 " in row for row in server.lines()), "initial SRV answer")
        publish_orphan(server, dns, "alias.example" if mode == "active" else "game.example")
        wait_orphan(server)
        if mode == "always":
            # A fresh owner must restore both address keys without another waiter, reload or owner expiry.
            wait_for(lambda: all(dns.count["fresh.invalid", q] for q in (1, 28)), "addresses after orphan SRV publication", 3)
            wait_refresh(server, 3, 0)
        else:
            assert not any(dns.count["fresh.invalid", q] for q in (1, 28)), dns.count
        with server.connect() as client:
            client.sendall(game_request(1))
            receive_fresh(server, client, backend)
        assert dns.count["srv"] == 2, dns.count


def waiting_owner(binary, *, retired):
    with backend_socket() as backend, DelayedAddressDNS(backend.getsockname()[1]) as dns, patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1])), relay(binary, {}) as server:
        server.settings["metrics"] = {"interval": 1}
        route = {"vhost": "game.example", "address": "srv.invalid", "rewrite": False}
        if not retired:
            # Both prewarm and the first client see TTL zero. The client keeps its own copy while waiting for A.
            dns.initial_ttl = 0
            dns.initial_answers = 2
            route["srv_failover"] = True
        server.settings["proxy"] = [route]
        server.reload({})
        wait_for(lambda: len(dns.count) == 3, "initial SRV and address queries")
        time.sleep(1.6)
        with server.connect() as old:
            old.sendall(game_request(1))
            wait_for(lambda: dns.held_address, "first client waiting for A")
            if retired:
                route["srv_failover"] = True
                server.reload({})
                time.sleep(0.5)  # The owner expires after the new generation has reused the cached target.
            publish_orphan(server, dns)
            wait_for(lambda: dns.count["fresh.invalid", 1], "address lookup after SRV replacement")
            dns.sock.sendto(*dns.held_address)
            receive_fresh(server, old, backend)
        with server.connect() as new:
            new.sendall(game_request(1))
            receive_fresh(server, new, backend)
        wait_orphan(server)
        assert dns.count["srv"] == dns.initial_answers + 1, dns.count


def prewarm_pressure(binary, pressure):
    with backend_socket() as backend, DNS(backend.getsockname()[1]) as dns, patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1]), MCRELAY_TEST_PREWARM_PRESSURE=pressure):
        port = backend.getsockname()[1]
        with relay(binary, {}, port, pheader=False) as server:
            server.settings["proxy"] = [{"vhost": "game.example", "address": "warm.invalid", "port": port, "dns_refresh": "always"}]
            server.reload({})
            wait_for(lambda: all(dns.count["warm.invalid", q] for q in (1, 28)), "warm route")
            with server.connect() as client:
                exchange(client, backend, b"", b"", 1)
            server.settings["proxy"].append({"vhost": "blocked.example", "address": "blocked.invalid", "port": port})
            server.reload({})
            message = f"prewarming paused by local resolver {pressure} pressure"
            wait_for(lambda: any(message in line for line in server.lines()), message)
            # No more requests or reloads. Only the shared route timer can wake the listener for expiry.
            before = dns.count.copy()
            wait_for(lambda: all(dns.count["warm.invalid", q] > before["warm.invalid", q] for q in (1, 28)), f"refresh under {pressure} pressure", 8)
            assert all(not dns.count["blocked.invalid", q] for q in (1, 28)), dns.count


def publish_failure(binary, failure, expected):
    with tempfile.TemporaryDirectory(prefix="mcrelay-publish-") as temp, patch.dict(os.environ, MCRELAY_TEST_PUBLISH_FAILURE=failure):
        server = Relay(Path(temp), binary, {}, 9, 3, False, None)
        try:
            wait_for(lambda: any("accepting connections." in s for s in server.lines()), "listener readiness")
            server.settings["dns_refresh"] = {"mode": "always"}
            server.config.write_text(json.dumps(server.settings))
            server.process.send_signal(signal.SIGUSR1)
            assert server.process.wait(timeout=7) == os.EX_SOFTWARE, (failure, server.lines(), server.console.read_text())
            message = f"Cannot publish the prepared proxy route generation: {os.strerror(expected)}."
            assert any(message in line for line in server.lines()), (failure, server.lines())
        finally:
            if server.process.poll() is None:
                server.stop()


if __name__ == "__main__":
    with host_file(Path(sys.argv[2])):
        transient_owner(sys.argv[1])
        transient_addresses(sys.argv[1])
        for mode in ("always", "off", "active"):
            orphan_owner(sys.argv[1], mode)
        waiting_owner(sys.argv[1], retired=True)
        waiting_owner(sys.argv[1], retired=False)
        for mode in ("capacity", "memory"):
            prewarm_pressure(sys.argv[1], mode)
        for cause, code in (("registry", errno.EOVERFLOW), ("time", errno.EOVERFLOW), ("io", errno.EIO), ("invalid", errno.EINVAL)):
            publish_failure(sys.argv[1], cause, code)
