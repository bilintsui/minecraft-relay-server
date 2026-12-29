#!/usr/bin/env python3
"""Exercise expiry, demand, SRV replacement and reload against a loopback DNS responder."""

from collections import Counter
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import struct
import sys
import threading
import time
from unittest.mock import patch

from connection_metrics import finish, workers
from inbound_proxy import backend_socket, exchange, game_request, read_exact, relay, require_close, wait_for


def wire_name(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


class DNS:
    def __init__(self, backend):
        self.backend = backend
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.count = Counter()
        self.target = "first.invalid"
        self.backup = None
        self.release = threading.Event()
        self.fail_srv = False
        self.done = threading.Event()
        self.error = None
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def respond(self, data):
        offset = 12
        labels = []
        while data[offset]:
            size = data[offset]
            labels.append(data[offset + 1:offset + 1 + size].decode())
            offset += size + 1
        name = ".".join(labels)
        query, cls = struct.unpack_from("!HH", data, offset + 1)
        assert cls == 1 and name.endswith(".invalid") and query in (1, 28, 33), (name, query)
        self.count[name, query] += 1
        ttl = 0 if name == "zero.invalid" else 2
        if self.backup is not None:
            if name != "backup.invalid":
                ttl = 60
            elif self.count[name, query] == 2:
                assert self.release.wait(5), "client waited for backup DNS"
        if query == 33:
            if self.fail_srv:
                return data[:2] + struct.pack("!5H", 0x8582, 1, 0, 0, 0) + data[12:offset + 5]
            payload = struct.pack("!HHH", 0, 1, self.backend) + wire_name(self.target)
        elif query == 1:
            payload = socket.inet_aton("127.0.0.1")
        else:
            # Authoritative NODATA with a cacheable SOA, except for the zero-TTL control.
            payload = b"\0\0" + struct.pack("!5I", 1, 60, 60, 60, ttl)
        record = b"\xc0\x0c" + struct.pack("!HHIH", 6 if query == 28 else query, 1, ttl, len(payload)) + payload
        answers = int(query != 28)
        if query == 33 and self.backup is not None:
            payload = struct.pack("!HHH", 1, 1, self.backup) + wire_name("backup.invalid")
            record += b"\xc0\x0c" + struct.pack("!HHIH", query, 1, ttl, len(payload)) + payload
            answers += 1
        return data[:2] + struct.pack("!5H", 0x8580, 1, answers, query == 28, 0) + data[12:offset + 5] + record

    def reply(self, data, addr):
        self.sock.sendto(self.respond(data), addr)

    def serve(self):
        try:
            while not self.done.is_set():
                try:
                    data, addr = self.sock.recvfrom(4096)
                except socket.timeout:
                    continue
                self.reply(data, addr)
        except Exception as error:
            self.error = error

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.done.set()
        self.thread.join(2)
        self.sock.close()
        assert not self.thread.is_alive() and not self.error, self.error


@contextmanager
def host_file(path):
    old = path.read_bytes() if path.exists() else None
    path.write_bytes(b"127.0.0.1 localhost\n")
    try:
        yield path
    finally:
        if old is None:
            path.unlink()
        else:
            path.write_bytes(old)


def reload_hosts(server, hosts, content):
    before = len(server.lines())
    candidate = hosts.with_suffix(".refresh-new")
    candidate.write_text(content)
    candidate.replace(hosts)
    wait_for(lambda: any("host table reloaded automatically" in s for s in server.lines()[before:]), "automatic hosts reload")


def activity(binary):
    with backend_socket() as backend, DNS(backend.getsockname()[1]) as dns, patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1])):
        port = backend.getsockname()[1]
        with relay(binary, {}, port, pheader=False) as server:
            server.settings["proxy"] = [
                {"vhost": "game.example", "address": "short.invalid", "port": port},
                {"vhost": "idle.example", "address": "idle.invalid", "port": port},
            ]
            server.reload({})
            wait_for(lambda: len(dns.count) == 4, "prewarming with refresh omitted")
            with server.connect() as client:
                exchange(client, backend, b"", b"", 1)
            # A matched STATUS while disabled is still activity. A mode-only reload preserves it.
            server.settings["dns_refresh"] = {"mode": "active"}
            server.reload({})
            wait_for(lambda: all(dns.count["short.invalid", q] >= 2 for q in (1, 28)), "STATUS activity after reload", 8)
            for q in (1, 28):
                assert dns.count["short.invalid", q] == 2 and dns.count["idle.invalid", q] == 1, dns.count
            with server.connect() as client:
                exchange(client, backend, b"", b"", 3)
            wait_for(lambda: not workers(server), "reap transfer worker")
            server.settings["proxy"][0]["address"] = "new.invalid"
            server.reload({})
            wait_for(lambda: all(dns.count["new.invalid", q] for q in (1, 28)), "replacement prewarm")
            time.sleep(5.4)
            assert all(dns.count["new.invalid", q] == 1 for q in (1, 28)), dns.count


def failed_owner(binary):
    owner = "_minecraft._tcp.srv.invalid"
    with backend_socket() as backend, DNS(backend.getsockname()[1]) as dns, patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1]), MCRELAY_TEST_PROXY_PEER_ERROR="1"):
        port = backend.getsockname()[1]
        with relay(binary, {}, port, pheader=False) as server:
            server.settings["dns_refresh"] = {"mode": "active"}
            server.settings["proxy"] = [
                {"vhost": "game.example", "address": "aborted.invalid", "port": port},
                {"vhost": "srv.example", "address": "srv.invalid", "dns_refresh": "always"},
                {"vhost": "other.example", "address": "anchor.invalid", "port": port, "dns_refresh": "always"},
            ]
            server.reload({})
            wait_for(lambda: len(dns.count) == 7, "prewarm owner, target and direct routes")
            dns.fail_srv = True
            # The vhost matches, but reading the socket endpoints fails before the waiter starts.
            with server.connect() as client:
                client.sendall(game_request(1))
                require_close(client)
            wait_for(lambda: dns.count[owner, 33] >= 2 and all(dns.count["anchor.invalid", q] >= 2 for q in (1, 28)), "owner failure and independent expiry", 8)
            time.sleep(0.5)
            for name in ("aborted.invalid", "first.invalid"):
                assert all(dns.count[name, q] == 1 for q in (1, 28)), dns.count
            # Renewing the SRV record with the same target must restore demand for both families.
            dns.fail_srv = False
            wait_for(lambda: all(dns.count["first.invalid", q] >= 2 for q in (1, 28)), "SRV target after owner recovery", 8)


def exercise(binary, hosts):
    owner = "_minecraft._tcp.srv.invalid"
    with backend_socket() as backend, DNS(backend.getsockname()[1]) as dns, patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1])):
        port = backend.getsockname()[1]
        with relay(binary, {}, port, pheader=False) as server:
            server.settings["dns_refresh"] = {"mode": "active", "active_seconds": 60}
            server.settings["proxy"] = [
                {"vhost": "game.example", "address": "active.invalid", "port": port},
                {"vhost": "quiet.example", "address": "quiet.invalid", "port": port},
                {"vhost": "off.example", "address": "off.invalid", "port": port, "dns_refresh": "off"},
                {"vhost": "zero.example", "address": "zero.invalid", "port": port, "dns_refresh": "always"},
                {"vhost": ["srv.example", "alias.example"], "address": "srv.invalid", "dns_refresh": "always"},
            ]
            server.reload({})
            wait_for(lambda: len(dns.count) == 11, "initial DNS prewarming")
            dns.target = "second.invalid"
            with server.connect() as client:
                request = game_request(2)
                client.sendall(request)
                with backend.accept()[0] as upstream:
                    upstream.settimeout(4)
                    assert read_exact(upstream, len(request)) == request
                    wait_for(lambda: workers(server), "live worker")
                    # Keep all traffic on this connection. Refresh must run without a Metrics channel.
                    wait_for(lambda: dns.count[owner, 33] >= 2 and all(dns.count["second.invalid", q] and dns.count["active.invalid", q] >= 2 for q in (1, 28)),
                             "active and SRV expiry", 9)
                    wait_for(lambda: all(dns.count["zero.invalid", q] >= 2 for q in (1, 28)), "idle recheck of zero-TTL A and NODATA", 3)
                    assert dns.count[owner, 33] == 2, dns.count
                    for qtype in (1, 28):
                        assert dns.count["second.invalid", qtype] == 1, dns.count
                        assert dns.count["active.invalid", qtype] == 2, dns.count
                        assert dns.count["zero.invalid", qtype] == 2, dns.count
                        for name in ("off.invalid", "quiet.invalid"):
                            assert dns.count[name, qtype] == 1, dns.count
                    assert not any("metrics schema=" in s for s in server.lines())
                    server.settings["dns_refresh"]["active_seconds"] = 59
                    server.reload({}, error=("dns_refresh.active_seconds", "an integer from 60 to 86400"))
                    server.settings["dns_refresh"]["active_seconds"] = 60
                    server.settings["metrics"] = {"interval": 300}
                    server.reload({})
                    reload_hosts(server, hosts, "127.0.0.1 localhost active.invalid\n")
                    client.shutdown(socket.SHUT_WR)
                    assert upstream.recv(1) == b""
            wait_for(lambda: not workers(server), "reap active route")
            reload_hosts(server, hosts, "127.0.0.1 localhost\n")
            server.settings["dns_refresh"]["mode"] = "off"
            for route in server.settings["proxy"]:
                route.pop("dns_refresh", None)
            server.reload({})
            time.sleep(0.5)
            before = dns.count.copy()
            time.sleep(5.4)
            assert before == dns.count, (before, dns.count)
            rows = finish(server)
            stats = rows["capacity", "supervisor"]
            assert stats["refresh_completed_total"] >= 5 and stats["refresh_failed_total"] == 0, stats
            for key in ("interests_refresh_current", "refresh_entries_current", "refresh_pending_current", "refresh_backoff_current", "refresh_transient_current"):
                assert stats[key] == 0, stats


def supplement(binary):
    # Keep the primary port bound without listening. Only the backup can serve the second request.
    with socket.socket() as primary, backend_socket() as backup:
        primary.bind(("127.0.0.1", 0))
        port = primary.getsockname()[1]
        with DNS(port) as dns, patch.dict(os.environ, MCRELAY_BENCH_DNS_PORT=str(dns.sock.getsockname()[1])), relay(binary, {}, port, pheader=False) as server:
            dns.backup = backup.getsockname()[1]
            server.settings["metrics"] = {"interval": 300}
            server.settings["proxy"] = [{"vhost": ["game.example", "alias.example"], "address": "srv.invalid", "srv_failover": True}]
            server.reload({})
            wait_for(lambda: len(dns.count) == 5, "prewarm primary and backup")
            time.sleep(5.3)  # Expire only backup addresses and pass the minimum background interval.
            assert all(count == 1 for count in dns.count.values()), dns.count
            try:
                with server.connect() as client:
                    client.sendall(game_request(1))
                    wait_for(lambda: dns.count["backup.invalid", 1] == 2, "one-time lookup of expired backup", 2)
                    assert client.recv(2048), "missing refusal while backup DNS was blocked"
                assert any("srv_targets: 1," in line and "status: reject_dstnoconnect" in line for line in server.lines()), server.lines()
            finally:
                dns.release.set()
            # A precedes AAAA in the scheduler. The second pure query proves that the first completion has arrived.
            wait_for(lambda: dns.count["backup.invalid", 28] == 2, "backup A publication")
            with server.connect() as client:
                exchange(client, backup, b"", b"", 1)
            assert any("srv_targets: 2," in line and "status: accept" in line for line in server.lines()), server.lines()
            before = dns.count.copy()
            time.sleep(5.3)
            assert before == dns.count, (before, dns.count)
            stats = finish(server)["capacity", "supervisor"]
            assert stats["refresh_completed_total"] == 2 and stats["refresh_failed_total"] == 0, stats
            timing = next(line for line in reversed(server.lines()) if "name=route_ms request_mode=short" in line)
            assert "srv_failover_started=1 srv_failover_ok=1 srv_failover_unavailable=1 srv_failover_limited=0" in timing, timing


if __name__ == "__main__":
    with host_file(Path(sys.argv[2])) as hosts_path:
        activity(sys.argv[1])
        exercise(sys.argv[1], hosts_path)
        failed_owner(sys.argv[1])
        supplement(sys.argv[1])
