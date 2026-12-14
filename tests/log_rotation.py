#!/usr/bin/env python3
"""Check the production listener's file ownership, visibility and rename/create rotation."""

import errno
import grp
import gzip
import json
import os
from pathlib import Path
import pwd
import signal
import socket
import subprocess
import sys
import tempfile

from inbound_proxy import Relay, backend_socket, endpoint_fields, game_request, read_exact, relay, require_close, unused_port, wait_for


def children(pid):
    return set(map(int, Path(f"/proc/{pid}/task/{pid}/children").read_text().split()))


def references(pid, path):
    identity = path.stat()
    count = 0
    for entry in Path(f"/proc/{pid}/fd").iterdir():
        try:
            descriptor = entry.stat()
        except FileNotFoundError:
            continue
        count += os.path.samestat(descriptor, identity)
    return count


def access(server):
    with server.connect() as sock:
        port = sock.getsockname()[1]
        sock.sendall(b"PROXY ")
        require_close(sock)
    return (endpoint_fields("src", "127.0.0.1", port) + ", status: reject_invalid_protocol, received: proxy_v1, expected: minecraft\n").encode()


def reload_log(server, destination, confirmation):
    server.settings["log"]["filename"] = str(destination)
    server.config.write_text(json.dumps(server.settings))
    server.process.send_signal(signal.SIGUSR1)
    wait_for(lambda: confirmation in server.log.read_bytes(), "log destination reload")


def lifecycle(binary):
    with backend_socket() as backend, relay(binary, {}, backend.getsockname()[1], pheader=False) as server:
        pid, log = server.process.pid, server.log
        helpers = wait_for(lambda: children(pid) if len(children(pid)) == 2 else None, "two resolver helpers")
        marker = access(server)
        assert log.read_bytes().endswith(marker) and references(pid, log) == 1
        assert all(references(child, log) == 0 for child in helpers)
        with server.connect() as client:
            request = game_request(2)
            client.sendall(request)
            with backend.accept()[0] as upstream:
                upstream.settimeout(4)
                assert read_exact(upstream, len(request)) == request
                worker, = children(pid) - helpers
                assert references(worker, log) == 0
                archive = log.with_suffix(".old")
                log.rename(archive)
                old = archive.read_bytes()
                access(server)
                assert not log.exists() and archive.read_bytes() == old and references(pid, archive) == 0
                log.symlink_to(archive)
                access(server)
                assert archive.read_bytes() == old
                log.unlink()
                log.touch(mode=0o600)
                assert log.read_bytes() == b""
                marker = access(server)
                assert log.read_bytes().endswith(marker) and references(pid, log) == 1
                if os.geteuid() != 0:
                    saved = log.read_bytes()
                    log.chmod(0o400)
                    access(server)
                    assert log.read_bytes() == saved and references(pid, log) == 0
                    log.chmod(0o600)
                    marker = access(server)
                    assert log.read_bytes().endswith(marker) and references(pid, log) == 1
                reload_log(server, log.parent / "missing" / "log", b"Cannot write candidate log")
                marker = access(server)
                assert log.read_bytes().endswith(marker) and references(pid, log) == 1
                new = log.with_name("changed.log")
                reload_log(server, new, b"Configuration reloaded.")
                assert references(pid, log) == 0 and references(pid, new) == 1
                old = log.read_bytes()
                marker = access(server)
                assert new.read_bytes().endswith(marker) and log.read_bytes() == old
                assert references(pid, log) == 0 and references(pid, new) == 1
                assert all(references(child, new) == 0 and references(child, log) == 0 for child in children(pid))
                upstream.sendall(b"still connected")
                assert read_exact(client, 15) == b"still connected"

    with tempfile.TemporaryDirectory(prefix="mcrelay-quiet-log-") as directory:
        server = Relay(Path(directory), binary, {}, 9, 0, False, None)
        try:
            wait_for(lambda: len(children(server.process.pid)) == 2, "silent listener startup")
            assert server.log.read_bytes() == b"" and references(server.process.pid, server.log) == 1
        finally:
            server.stop()


def missing_log_reload(binary):
    with tempfile.TemporaryDirectory(prefix="mcrelay-reload-log-") as directory, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        root = Path(directory)
        path = root / "notify"
        notify.bind(str(path))
        notify.settimeout(5)
        server = Relay(root, binary, {}, 9, 3, False, None, notify_socket=path)

        def reload_and_wait():
            server.process.send_signal(signal.SIGUSR1)
            assert b"RELOADING=1" in notify.recv(512).splitlines()
            assert b"READY=1" in notify.recv(512).splitlines()

        def require_refused(port):
            with socket.socket() as sock:
                sock.settimeout(4)
                assert sock.connect_ex(("127.0.0.1", port)) == errno.ECONNREFUSED, port

        try:
            assert b"READY=1" in notify.recv(512).splitlines()
            old_port, new_port = server.port, unused_port()
            server.settings["listen"]["port"] = new_port
            server.config.write_text(json.dumps(server.settings))
            server.log.unlink()
            reload_and_wait()
            require_refused(new_port)
            access(server)
            assert not server.log.exists(), "reload or traffic recreated the missing log"

            server.log.touch(mode=0o600)
            marker = access(server)
            assert server.log.read_bytes().endswith(marker), "logging did not resume on the original endpoint"
            require_refused(new_port)
            reload_and_wait()
            server.port = new_port
            marker = access(server)
            assert server.log.read_bytes().endswith(marker), "retry did not apply the saved configuration"
            require_refused(old_port)
        finally:
            server.stop()


def stanzas(binary, logrotate):
    root = Path(__file__).resolve().parents[1]
    owner = pwd.getpwuid(os.getuid()).pw_name + " " + grp.getgrgid(os.getgid()).gr_name
    for template, packaged_owner in [("doc/configuration/logrotate/mcrelay", "nobody nogroup"), ("packaging/deb/mcrelay.logrotate", "mcrelay mcrelay")]:
        with relay(binary, {}) as server:
            log = server.log
            config = log.with_name("rotate.conf")
            stanza = (root / template).read_text()
            assert stanza.count("/var/log/mcrelay/access.log") == 1 and stanza.count("create 0644 " + packaged_owner) == 1
            config.write_text(stanza.replace("/var/log/mcrelay/access.log", str(log)).replace("create 0644 " + packaged_owner, "create 0644 " + owner))
            config.chmod(0o600)
            command = [logrotate, "--force", "--state", str(log.with_name("state")), str(config)]
            first = access(server)
            subprocess.run(command, check=True, timeout=10)
            second = access(server)
            assert log.read_bytes().endswith(second) and first not in log.read_bytes()
            subprocess.run(command, check=True, timeout=10)
            third = access(server)
            assert log.read_bytes().endswith(third)
            assert log.with_suffix(".log.1").read_bytes().endswith(second)
            with gzip.open(log.with_suffix(".log.2.gz")) as archive:
                assert archive.read().endswith(first)


if __name__ == "__main__":
    if len(sys.argv) == 2:
        lifecycle(sys.argv[1])
        missing_log_reload(sys.argv[1])
    else:
        stanzas(*sys.argv[1:])
