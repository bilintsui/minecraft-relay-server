#!/usr/bin/env python3
"""Check that the configured CTest build contains the tests required by CI."""

import argparse
import json
import subprocess


REQUIRED_TESTS = {
    "ci_release",
    "connection_dial",
    "connection_metrics",
    "connection_metrics_timeout",
    "dns_refresh",
    "dns_refresh_failures",
    "happy_eyeballs",
    "inbound_proxy",
    "listener_assembly_proxy",
    "listener_assembly_proxy_v2",
    "log_rotation",
    "metrics_report",
    "network_relay",
    "packaging_preflight",
    "packaging_purge",
    "proxy_chain",
    "proxy_short_abort",
    "proxy_socket_errors",
    "proxy_v2",
    "redact_accept_log",
    "resolver_cache_fork",
    "resolver_cache_model",
    "resolver_cache_pool",
    "resolver_cache_reclaim",
    "resolver_refresh",
    "route_dynamic_isolation",
    "route_generation_registry",
    "route_isolation",
    "route_resolution",
    "route_storage",
    "session_logging",
    "srv_failover",
    "version",
    "version_log",
    "version_log_report",
    "worker_results",
    "worker_trim",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir")
    parser.add_argument("extra_tests", nargs="*", help="additional tests required by this job")
    args = parser.parse_args()

    listing = subprocess.check_output(["ctest", "--test-dir", args.build_dir, "--show-only=json-v1"])
    registered = {test["name"] for test in json.loads(listing)["tests"]}
    missing = (REQUIRED_TESTS | set(args.extra_tests)) - registered
    if missing:
        raise SystemExit("Missing CTest registrations: " + ", ".join(sorted(missing)))


if __name__ == "__main__":
    main()
