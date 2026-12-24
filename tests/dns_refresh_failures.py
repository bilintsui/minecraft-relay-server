#!/usr/bin/env python3
"""Keep refresh deadlines under prewarm pressure and preserve fatal publication errors."""

import errno
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
from unittest.mock import patch

from dns_refresh import DNS, host_file
from inbound_proxy import Relay, backend_socket, exchange, relay, wait_for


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
        for mode in ("capacity", "memory"):
            prewarm_pressure(sys.argv[1], mode)
        for cause, code in (("registry", errno.EOVERFLOW), ("time", errno.EOVERFLOW), ("io", errno.EIO), ("invalid", errno.EINVAL)):
            publish_failure(sys.argv[1], cause, code)
