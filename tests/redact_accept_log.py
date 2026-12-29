#!/usr/bin/env python3
"""Regression tests for converting saved access logs to redacted copies."""

import gzip
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOL = Path(__file__).resolve().parents[1] / "tools" / "redact-accept-log.py"
INFO = b"[2026-12-08 01:30:00 UTC+08:00] [INFO] "
WARN = b"[2026-12-08 01:30:00 UTC+08:00] [WARN] "
CRIT = b"[2026-12-08 01:30:00 UTC+08:00] [CRIT] "
ROUTE = b"src: 192.0.2.14:51024, type: game, vhost: play.example, dst: upstream.example:25565"
REDACTED_ROUTE = b"src: [REDACTED]:51024, type: game, vhost: [REDACTED], dst: [REDACTED]:25565"
ACCEPT = b", status: accept, username: Player\n"
REDACTED_ACCEPT = b", status: accept, username: [REDACTED]\n"
WORKER = b", worker_pid: 18432, session: 2a9b84f4-7a50-46e9-bf59-25000a52651a/37"


class RedactAcceptLogTests(unittest.TestCase):
    def run_tool(self, data=None, source="-", expected=0, options=()):
        result = subprocess.run([sys.executable, str(TOOL), *options, str(source)], input=data, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertEqual(bool(result.stderr), bool(expected), result.stderr)
        return result

    def test_independent_keep_options(self):
        peer = b"peer: 2001:db8::1, peer_port: 41234, peer_family: ipv6, proxy: accepted_trusted, "
        route = b"src: 192.0.2.14, src_port: 51024, src_family: ipv4, type: transfer, vhost: play.example"
        target = b", dst: backend.example, dst_port: 64104, dst_ip: 2001:db8::20, dst_family: ipv6, dst_candidates: dual, attempts: 1, connect_ms: 31"
        raw = INFO + peer + route + target + WORKER + ACCEPT
        fields = {
            "--keep-client-ips": b"192.0.2.14",
            "--keep-peer-ips": b"2001:db8::1",
            "--keep-vhosts": b"play.example",
            "--keep-backend-names": b"backend.example",
            "--keep-backend-ips": b"2001:db8::20",
            "--keep-usernames": b"Player",
        }
        for option in fields:
            with self.subTest(option=option):
                expected = raw
                for other, value in fields.items():
                    if other != option:
                        expected = expected.replace(value, b"[REDACTED]")
                self.assertEqual(self.run_tool(raw, options=(option,)).stdout, expected)
        self.assertEqual(self.run_tool(raw, options=tuple(fields)).stdout, raw)

    def test_keep_backend_names_and_ips_across_formats(self):
        source = b"src: 192.0.2.14, src_port: 51024, src_family: ipv4, type: motd, vhost: play.example"
        hostname = b", dst: upstream.example, dst_port: 64104, dst_ip: 2001:db8::20, dst_family: ipv6"
        numeric = b", dst: 2001:db8::20, dst_port: 25565, dst_family: ipv6"
        raw = INFO + source + hostname + b", status: accept\n" + INFO + source + numeric + b", status: accept\n"
        for value in (b"upstream.example", b"198.51.100.8", b"[2001:db8::20]", b"2001:db8::20"):
            raw += INFO + ROUTE.replace(b"upstream.example", value) + ACCEPT
        kept = raw.replace(b"192.0.2.14", b"[REDACTED]").replace(b"play.example", b"[REDACTED]").replace(b"Player", b"[REDACTED]")
        names = kept.replace(b"198.51.100.8", b"[REDACTED]").replace(b"[2001:db8::20]", b"[REDACTED]").replace(b"2001:db8::20", b"[REDACTED]")
        self.assertEqual(self.run_tool(raw, options=("--keep-backend-names",)).stdout, names)
        self.assertEqual(self.run_tool(raw, options=("--keep-backend-ips",)).stdout, kept.replace(b"upstream.example", b"[REDACTED]"))
        self.assertEqual(self.run_tool(raw, options=("--keep-backends",)).stdout, kept)

    def test_keep_options_cover_unpaired_endings_and_setup_failures(self):
        peer = b"peer: [2001:db8::1]:41234, proxy: accepted_trusted, "
        source = WARN + peer + b"src: 192.0.2.14:51024"
        raw = source + b", status: abort_short\n" + source + WORKER + b", status: worker_exit, signal: SIGKILL\n"
        raw += source + b", type: game" + WORKER + b", status: disconnect, reason: error\n"
        raw += WARN + peer + ROUTE + WORKER + b", status: reject_seedoverflow, username: Player\n"
        raw += source + b", type: game, dst: upstream.example:25565" + WORKER + b", status: reject_rewritefailed, username: Player\n"
        options = ("--keep-peer-ips", "--keep-usernames", "--keep-backend-names")
        expected = raw.replace(b"192.0.2.14", b"[REDACTED]").replace(b"play.example", b"[REDACTED]")
        self.assertEqual(self.run_tool(raw, options=options).stdout, expected)

    def test_global_client_mask_takes_precedence_over_retained_fields(self):
        peer = b"peer: [::ffff:c000:20e]:41234, proxy: accepted_trusted, "
        before = INFO + peer + ROUTE.replace(b"192.0.2.14", b"192.0.2.30").replace(b"upstream.example", b"192.0.2.14") + ACCEPT
        raw = before + INFO + ROUTE + ACCEPT
        options = ("--keep-peer-ips", "--keep-backends", "--keep-usernames", "--keep-vhosts")
        local = raw.replace(b"src: 192.0.2.30", b"src: [REDACTED]").replace(b"src: 192.0.2.14", b"src: [REDACTED]")
        expected = local.replace(b"[::ffff:c000:20e]", b"[REDACTED]").replace(b"192.0.2.14", b"[REDACTED]")
        self.assertEqual(self.run_tool(raw, options=options).stdout, expected)
        self.assertEqual(self.run_tool(raw, options=(*options, "--no-global-client-mask")).stdout, local)
        self.assertEqual(self.run_tool(raw, options=(*options, "--keep-client-ips")).stdout, raw)

    def test_scope_all_includes_rejections_and_aborts(self):
        src = WARN + b"src: 192.0.2.14:51024"
        proxy = WARN + b"peer: 198.51.100.8:41234, status: reject_proxy_exception, exception: untrusted_source\n"
        raw = proxy + src + b", status: abort_init\n" + src + b", status: reject_invalid_protocol, received: unknown, expected: minecraft\n"
        raw += src + b", type: motd, vhost: play.example, status: reject_vhostinvalid\n"
        raw += WARN + ROUTE + WORKER + b", status: reject_dstnoresolve, username: Player\n"
        raw += WARN + ROUTE + WORKER + b", status: reject_dstnoconnect, username: Player\n"
        self.assertEqual(self.run_tool(raw, options=("--scope", "accepted")).stdout, raw)
        expected = raw.replace(b"192.0.2.14", b"[REDACTED]").replace(b"198.51.100.8", b"[REDACTED]").replace(b"play.example", b"[REDACTED]")
        self.assertEqual(self.run_tool(raw, options=("--scope", "all", "--keep-backends", "--keep-usernames")).stdout, expected)
        expected = expected.replace(b"upstream.example", b"[REDACTED]").replace(b"Player", b"[REDACTED]")
        self.assertEqual(self.run_tool(raw, options=("--scope", "all")).stdout, expected)

    def test_keep_backends_includes_failed_dials(self):
        setup = WARN + b"src: 192.0.2.30, src_port: 51024, src_family: ipv4, type: motd, vhost: play.example"
        raw = setup + b", dst: upstream.example, dst_port: 64104, dst_ip: 2001:db8::20, dst_family: ipv6, status: reject_dstnoconnect\n"
        raw += WARN + ROUTE.replace(b"upstream.example", b"198.51.100.8") + b", status: reject_dstnoconnect, username: Player\n"
        self.assertEqual(self.run_tool(raw, options=("--keep-backends",)).stdout, raw)
        expected = raw.replace(b"198.51.100.8", b"[REDACTED]").replace(b"2001:db8::20", b"[REDACTED]")
        self.assertEqual(self.run_tool(raw, options=("--keep-backend-names",)).stdout, expected)

    def test_keep_flags_require_exact_names_and_valid_records(self):
        good = INFO + ROUTE + WORKER + ACCEPT
        self.assertEqual(self.run_tool(good, options=("--keep-user",), expected=2).stdout, b"")
        options = ("--keep-usernames", "--keep-vhosts", "--keep-backends")
        ambiguous = good.rstrip(b"\n") + b", dst: extra.example:25566" + WORKER + ACCEPT
        for bad in (ambiguous, WARN + ROUTE + ACCEPT):
            with self.subTest(bad=bad):
                self.assertEqual(self.run_tool(good + bad, options=options, expected=1).stdout, b"")

    def test_legacy_login_and_server_list_records(self):
        login = INFO + ROUTE + b", status: accept, username: \n"
        motd = INFO + ROUTE.replace(b"type: game", b"type: motd") + b", status: accept\n"
        expected_motd = INFO + REDACTED_ROUTE.replace(b"type: game", b"type: motd") + b", status: accept\n"
        self.assertEqual(self.run_tool(login + motd).stdout, INFO + REDACTED_ROUTE + REDACTED_ACCEPT + expected_motd)

    def test_proxied_transfer_retains_worker_identity(self):
        proxied_route = b"peer: [2001:db8::1]:49832, proxy: accepted_trusted, " + ROUTE.replace(b"type: game", b"type: transfer")
        expected_route = b"peer: [REDACTED]:49832, proxy: accepted_trusted, " + REDACTED_ROUTE.replace(b"type: game", b"type: transfer")
        accept = INFO + proxied_route + WORKER + ACCEPT
        redacted = self.run_tool(accept).stdout
        self.assertEqual(redacted, INFO + expected_route + WORKER + REDACTED_ACCEPT)
        self.assertEqual(self.run_tool(redacted).stdout, redacted)

    def test_redacts_field_like_text_and_preserves_unterminated_record(self):
        route = ROUTE.replace(b"play.example", b"play.example, status: display, dst: extra.example")
        accept = INFO + route + b", worker_pid: 18432, status: accept, username: User, status: note, src: test.example"
        self.assertEqual(self.run_tool(accept).stdout, INFO + REDACTED_ROUTE + b", worker_pid: 18432" + REDACTED_ACCEPT.rstrip(b"\n"))

    def test_preserves_only_an_explicit_source_port(self):
        for address, expected in ((b"[2001:db8::1234]:51024", b"[REDACTED]:51024"), (b"2001:db8::1234", b"[REDACTED]"), (b"[REDACTED]", b"[REDACTED]")):
            with self.subTest(address=address):
                route = ROUTE.replace(b"192.0.2.14:51024", address).replace(b"upstream.example", b"2001:db8::5678")
                redacted = REDACTED_ROUTE.replace(b"[REDACTED]:51024", expected)
                self.assertEqual(self.run_tool(INFO + route + ACCEPT).stdout, INFO + redacted + REDACTED_ACCEPT)

    def test_redacts_session_endings_without_requiring_the_accept_record(self):
        disconnect = b", type: game" + WORKER + b", status: disconnect, reason: error, errno: EPIPE\n"
        worker_exit = WORKER + b", status: worker_exit, signal: SIGTERM\n"
        source = b"src: 192.0.2.14:51024"
        proxied = b"peer: [2001:db8::1]:45200, proxy: accepted_trusted, " + source
        redacted_source = b"src: [REDACTED]:51024"
        redacted_proxy = b"peer: [REDACTED]:45200, proxy: accepted_trusted, " + redacted_source
        original = WARN + source + disconnect + WARN + proxied + worker_exit
        expected = WARN + redacted_source + disconnect + WARN + redacted_proxy + worker_exit
        self.assertEqual(self.run_tool(original).stdout, expected)
        self.assertEqual(self.run_tool(expected).stdout, expected)

    def test_preserves_session_relay_statistics(self):
        peer = b"peer: 2001:db8::1, peer_port: 41234, peer_family: ipv6, proxy: accepted_trusted, "
        source = peer + b"src: 192.0.2.14, src_port: 51024, src_family: ipv4, type: transfer" + WORKER + b", status: disconnect, reason: "
        records = (
            INFO + source + b"closed, relay_ms: 0, bytes_to_client: 0, bytes_to_upstream: 0\n",
            INFO + source + b"idle, bytes_to_client: 18446744073709551615, bytes_to_upstream: 0\n",
            WARN + source + b"error, errno: EPIPE, side: client, operation: send, read_eof: true, pending_bytes: 219"
            b", relay_ms: 18446744073709551, bytes_to_client: 1234, bytes_to_upstream: 18446744073709551615\n",
        )
        raw = b"".join(records)
        masked = raw.replace(b"192.0.2.14", b"[REDACTED]")
        self.assertEqual(self.run_tool(raw).stdout, masked.replace(b"2001:db8::1", b"[REDACTED]"))
        options = ("--scope", "all", "--mask", "indexed", "--keep-client-ips", "--redact-ip", "192.0.2.14")
        expected = masked.replace(b"2001:db8::1", b"[PEER-1]")
        self.assertEqual(self.run_tool(gzip.compress(raw), options=options).stdout, expected)
        self.assertEqual(self.run_tool(expected, options=options).stdout, expected)

    def test_invalid_relay_statistics_stop_all_output(self):
        source = INFO + b"src: 192.0.2.14:51024"
        closed = source + b", type: game" + WORKER + b", status: disconnect, reason: closed"
        counters = b", bytes_to_client: 1, bytes_to_upstream: 2"
        invalid = (
            closed + b", relay_ms: 1",
            closed + b", bytes_to_client: 1",
            closed + b", bytes_to_upstream: 2",
            closed + b", bytes_to_upstream: 2, bytes_to_client: 1",
            closed + counters + b", relay_ms: 1",
            closed + counters + counters,
            closed + b", relay_ms: -1" + counters,
            closed + b", relay_ms: 18446744073709552" + counters,
            closed + b", bytes_to_client: 18446744073709551616, bytes_to_upstream: 0",
            closed + b", bytes_to_client: 0, bytes_to_upstream: 18446744073709551616",
            source + WORKER + b", status: worker_exit, exit_code: 0" + counters,
        )
        for record in invalid:
            with self.subTest(record=record):
                result = self.run_tool(INFO + ROUTE + WORKER + ACCEPT + record + b"\n", expected=1)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"line 2: unrecognized session ending", result.stderr)

    def test_redacts_post_connect_rejections_as_standalone_records(self):
        seed = ACCEPT.replace(b"status: accept", b"status: reject_seedoverflow")
        rewrite = ACCEPT.replace(b"status: accept", b"status: reject_rewritefailed")
        transfer = b"src: 192.0.2.14:51024, type: transfer, dst: upstream.example:25565"
        redacted_transfer = b"src: [REDACTED]:51024, type: transfer, dst: [REDACTED]:25565"
        original = WARN + ROUTE + seed + WARN + transfer + WORKER + rewrite
        expected = WARN + REDACTED_ROUTE + seed.replace(b"Player", b"[REDACTED]")
        expected += WARN + redacted_transfer + WORKER + rewrite.replace(b"Player", b"[REDACTED]")
        self.assertEqual(self.run_tool(original).stdout, expected)
        self.assertEqual(self.run_tool(expected).stdout, expected)

    def test_redacts_short_abort_retaining_ports(self):
        provenance = b", proxy: accepted_trusted, "
        status = b", status: abort_short\n"
        original = WARN + b"peer: [2001:db8::1]:45200" + provenance + b"src: 192.0.2.14:51024" + status
        expected = WARN + b"peer: [REDACTED]:45200" + provenance + b"src: [REDACTED]:51024" + status
        self.assertEqual(self.run_tool(original).stdout, expected)

    def test_other_records_pass_through(self):
        records = (
            INFO + b"metrics schema=1 seq=1 family=meta\n",
            INFO + b"diagnostic, status: accept\n",
            WARN + ROUTE + WORKER + b", status: reject_dstnoconnect, username: User, status: accept, username: literal\n",
            WARN + ROUTE + WORKER + b", status: reject_dstnoconnect, username: User, status: disconnect, status: worker_exit\n",
            WARN + b"src: 192.0.2.14:51024, type: motd, vhost: play.example, status: accept, status: reject_vhostinvalid\n",
            WARN + ROUTE.replace(b"type: game", b"type: motd").replace(b"vhost: play.example", b"vhost: play.example, status: accept")
            + b", status: reject_dstnoconnect\n",
            WARN + b"peer: [2001:db8::1]:45200, status: reject_proxy_exception, exception: read_error, error: note, status: abort_short\n",
        )
        data = b"".join(records)
        self.assertEqual(self.run_tool(data).stdout, data)

    def test_masks_accepted_source_in_earlier_and_later_records(self):
        peer = b"peer: 198.51.100.88:41200, proxy: accepted_trusted, "
        redacted_peer = b"peer: [REDACTED]:41200, proxy: accepted_trusted, "
        abort = WARN + b"src: 192.0.2.14:51111, status: abort_init\n"
        before = abort + WARN + b"src: 192.0.2.140:51111, status: abort_init\n"
        before += WARN + b"peer: 192.0.2.14:50200, proxy: accepted_trusted, src: 198.51.100.88:49999, status: abort_init\n"
        accept = INFO + peer + ROUTE + WORKER + ACCEPT
        after = INFO + b"Connections from 192.0.2.14:57200 and 198.51.100.88 to 192.0.2.14.\n"
        expected_before = before.replace(b"192.0.2.14:", b"[REDACTED]:")
        expected_after = INFO + b"Connections from [REDACTED]:57200 and 198.51.100.88 to [REDACTED].\n"
        data = gzip.compress(before) + gzip.compress(accept + after)
        result = self.run_tool(data).stdout
        self.assertEqual(result, expected_before + INFO + redacted_peer + REDACTED_ROUTE + WORKER + REDACTED_ACCEPT + expected_after)
        self.assertEqual(self.run_tool(result).stdout, result)

    def test_masks_ipv4_after_label_colon(self):
        diagnostic = INFO + b"address:192.0.2.14, client-ip:192.0.2.14:51101, source:192.0.2.14: ready, other:192.0.2.140.\n"
        expected = INFO + b"address:[REDACTED], client-ip:[REDACTED]:51101, source:[REDACTED]: ready, other:192.0.2.140.\n"
        self.assertEqual(self.run_tool(diagnostic + INFO + ROUTE + ACCEPT).stdout, expected + INFO + REDACTED_ROUTE + REDACTED_ACCEPT)

    def test_keeps_ipv6_tails_and_masks_complete_mapped_addresses(self):
        preserved = INFO + b"2001:db8::192.0.2.14, abcd::192.0.2.14, address:2001:db8::192.0.2.14.\n"
        mapped = INFO + b"::ffff:192.0.2.14, address:::ffff:192.0.2.14.\n"
        expected = INFO + b"[REDACTED], address:[REDACTED].\n"
        self.assertEqual(self.run_tool(preserved + mapped + INFO + ROUTE + ACCEPT).stdout, preserved + expected + INFO + REDACTED_ROUTE + REDACTED_ACCEPT)

    def test_session_endings_alone_do_not_seed_address_redaction(self):
        abort = WARN + b"src: 192.0.2.14:51111, status: abort_init\n"
        ending = WARN + b"src: 192.0.2.14:51024, type: game" + WORKER + b", status: disconnect, reason: error\n"
        expected = ending.replace(b"192.0.2.14", b"[REDACTED]")
        self.assertEqual(self.run_tool(abort + ending).stdout, abort + expected)

    def test_masks_split_endpoints_and_keeps_ports_families_and_error_details(self):
        proxy = b"peer: 2001:db8::1, peer_port: 41234, peer_family: ipv6, proxy: accepted_trusted, "
        source = b"src: 192.0.2.14, src_port: 51024, src_family: ipv4, type: game"
        target = b", dst: backend.example, dst_port: 64104, dst_ip: 2001:db8::20, dst_family: ipv6, dst_candidates: dual, attempts: 4, connect_ms: 5000"
        accepted = INFO + proxy + source + b", vhost: play.example" + target + WORKER + ACCEPT
        details = b", status: disconnect, reason: error, errno: 1234, side: client, operation: send, read_eof: true, pending_bytes: 512\n"
        ending = WARN + proxy + source + WORKER + details
        before = WARN + b"src: 192.0.2.14:51025, status: abort_init\n"
        expected_proxy = proxy.replace(b"2001:db8::1", b"[REDACTED]")
        expected_source = source.replace(b"192.0.2.14", b"[REDACTED]")
        expected_target = target.replace(b"backend.example", b"[REDACTED]").replace(b"2001:db8::20", b"[REDACTED]")
        expected = (before.replace(b"192.0.2.14", b"[REDACTED]")
                    + INFO + expected_proxy + expected_source + b", vhost: [REDACTED]" + expected_target + WORKER + REDACTED_ACCEPT
                    + WARN + expected_proxy + expected_source + WORKER + details)
        result = self.run_tool(gzip.compress(before + accepted) + gzip.compress(ending)).stdout
        self.assertEqual(result, expected)
        self.assertEqual(self.run_tool(result).stdout, expected)

    def test_srv_targets(self):
        source = INFO + b"src: 192.0.2.14, src_port: 51024, src_family: ipv4, type: "
        dst = b", vhost: play.example, dst: backup.example, dst_port: 25566, dst_ip: 192.0.2.20, dst_family: ipv4, dst_candidates: dual"
        for kind, ending in ((b"motd", b", status: accept\n"), (b"game", WORKER + ACCEPT)):
            for attempts, targets in ((1, 1), (5, 2), (128, 32), (128, 128)):
                suffix = b", attempts: %d, connect_ms: 1500, srv_targets: %d" % (attempts, targets)
                output = self.run_tool(source + kind + dst + suffix + ending).stdout
                self.assertIn(suffix, output)
                self.assertNotIn(b"192.0.2.", output)
                self.assertNotIn(b".example", output)
            for attempts, targets in ((1, 0), (1, 2), (5, 1), (129, 128)):
                suffix = b", attempts: %d, connect_ms: 1500, srv_targets: %d" % (attempts, targets)
                self.assertEqual(self.run_tool(source + kind + dst + suffix + ending, expected=1).stdout, b"")

    def test_status_candidate_families(self):
        setup = (INFO + b"src: 192.0.2.14, src_port: 51024, src_family: ipv4, type: motd, vhost: play.example, "
                 b"dst: 2001:db8::20, dst_port: 25565, dst_family: ipv6, dst_candidates: ")
        for candidates in (b"ipv6_only", b"dual", b"unknown"):
            raw = setup + candidates + b", status: accept\n"
            self.assertEqual(self.run_tool(raw).stdout, raw.replace(b"192.0.2.14", b"[REDACTED]").replace(b"play.example", b"[REDACTED]").replace(b"2001:db8::20", b"[REDACTED]"))
        for invalid in (b"ipv4_only", b"other"):
            self.assertEqual(self.run_tool(setup + invalid + b", status: accept\n", expected=1).stdout, b"")

    def test_masks_dialed_ip_on_rejection_without_hiding_host_or_source(self):
        setup = WARN + b"src: 192.0.2.30, src_port: 51024, src_family: ipv4, type: motd, vhost: play.example"
        failure = b", status: reject_dstnoconnect\n"
        hostname = b", dst: backend.example, dst_port: 64104, dst_ip: 2001:db8::20, dst_family: ipv6"
        numeric = b", dst: 2001:db8::20, dst_port: 25565, dst_family: ipv6"
        login = setup.replace(b"type: motd", b"type: game") + numeric + WORKER + failure.rstrip(b"\n") + b", username: Player\n"
        raw = setup + hostname + failure + setup + numeric + failure + login
        self.assertEqual(self.run_tool(raw).stdout, raw.replace(b"2001:db8::20", b"[REDACTED]"))

    def test_split_destination_does_not_treat_ipv6_tail_as_port(self):
        route = (INFO + b"src: 2001:db8::20, src_port: 51024, src_family: ipv6, type: motd, vhost: play.example, "
                 b"dst: backend.example, dst_port: 25565, dst_ip: 2001:db8::30, dst_family: ipv6, status: accept\n")
        reject = (WARN + b"src: 192.0.2.30, src_port: 51024, src_family: ipv4, type: game, vhost: play.example, "
                  b"dst: 2001:db8::20:443, dst_port: 25565, status: reject_dstnoresolve, username: Player\n")
        no_port = reject.replace(b", dst_port: 25565", b"")
        self.assertTrue(self.run_tool(route + reject + no_port).stdout.endswith(reject + no_port))

    def test_keeps_unresolved_records_with_unknown_destination_fields(self):
        split = b"src: 192.0.2.30, src_port: 51024, src_family: ipv4"
        for source, destination in ((b"src: 192.0.2.30:51024", b", dst: :0"), (split, b", dst: "), (split, b"")):
            with self.subTest(source=source, destination=destination):
                raw = WARN + source + b", type: game, vhost: play.example" + destination + WORKER
                raw += b", status: reject_dstnoresolve, username: User, status: accept\n"
                self.assertEqual(self.run_tool(raw).stdout, raw)

    def test_requires_address_family_for_split_dialed_endpoints(self):
        for status in (b"accept", b"reject_dstnoconnect", b"reject_seedoverflow", b"reject_rewritefailed"):
            with self.subTest(status=status):
                vhost = b"" if status == b"reject_rewritefailed" else b", vhost: play.example"
                setup = b"src: 192.0.2.30, src_port: 51024, src_family: ipv4, type: game" + vhost
                record = setup + b", dst: 192.0.2.20, dst_port: 25565" + WORKER + b", status: " + status + b", username: User\n"
                self.assertEqual(self.run_tool((INFO if status == b"accept" else WARN) + record, expected=1).stdout, b"")

    def test_matches_mapped_ipv4_and_equivalent_ipv6_literals(self):
        mapped = ROUTE.replace(b"192.0.2.14:51024", b"[::ffff:c000:20e]:51024")
        ipv6 = ROUTE.replace(b"192.0.2.14:51024", b"[2001:0DB8:0:0:0:0:0:14]:51024").replace(b"type: game", b"type: motd")
        warning = WARN + b"src: 192.0.2.14:51025, status: abort_init\n"
        warning += WARN + b"src: [2001:db8::14]:51026, type: motd, vhost: play.example, dst: 2001:db8::14:443, status: reject_dstnoconnect\n"
        distinct = b"Distinct 2001:db8::140, 2001:db8::14:443 and abcd:2001:db8::14 remain.\n"
        diagnostic = INFO + b"Addresses ::FFFF:192.0.2.14 and 2001:db8::14. " + distinct
        expected_warning = WARN + b"src: [REDACTED]:51025, status: abort_init\n"
        expected_warning += WARN + b"src: [REDACTED]:51026, type: motd, vhost: play.example, dst: [REDACTED]:443, status: reject_dstnoconnect\n"
        expected_diagnostic = INFO + b"Addresses [REDACTED] and [REDACTED]. " + distinct
        accepted = INFO + mapped + ACCEPT + INFO + ipv6 + b", status: accept\n"
        expected_accepts = INFO + REDACTED_ROUTE + REDACTED_ACCEPT + INFO + REDACTED_ROUTE.replace(b"type: game", b"type: motd") + b", status: accept\n"
        self.assertEqual(self.run_tool(warning + diagnostic + accepted).stdout, expected_warning + expected_diagnostic + expected_accepts)

    def test_valid_warn_rejection_has_precedence_over_info_status_text(self):
        vhost, _, destination = ROUTE.partition(b", dst: ")
        status_text = b", dst: " + destination + ACCEPT
        for worker in (b"", WORKER):
            with self.subTest(worker=worker):
                rejection = WARN + vhost + worker + b", status: reject_vhostinvalid, username: Player" + status_text
                self.assertEqual(self.run_tool(rejection).stdout, rejection)

    def test_unselected_rejection_boundaries_still_apply_global_masks(self):
        text = b", type: game, vhost: x, status: abort_short, status: reject_vhostinvalid, username: y"
        legacy = WARN + b"src: 192.0.2.14:51024" + text + b", status: reject_vhostinvalid, username: Player\n"
        split = WARN + b"src: 192.0.2.15, src_port: 51024, src_family: ipv4" + text + WORKER + b", status: reject_vhostinvalid, username: Player\n"
        self.assertEqual(self.run_tool(legacy + split).stdout, legacy + split)
        expected = legacy.replace(b"192.0.2.14", b"[REDACTED]") + split.replace(b"192.0.2.15", b"[REDACTED]")
        result = self.run_tool(legacy + split + INFO + ROUTE + ACCEPT, options=("--redact-ip", "192.0.2.15"))
        self.assertEqual(result.stdout, expected + INFO + REDACTED_ROUTE + REDACTED_ACCEPT)

    def test_split_worker_disambiguates_rejection_fields(self):
        source = WARN + b"src: 192.0.2.30, src_port: 51024, src_family: ipv4, type: transfer, vhost: "
        host = b"x, status: abort_short, status: reject_vhostinvalid, username: y"
        ending = b", status: reject_vhostinvalid, username: Player\n"
        for worker in (b", worker_pid: 18432", WORKER):
            with self.subTest(worker=worker):
                raw = source + host + worker + ending
                expected = source.replace(b"192.0.2.30", b"[REDACTED]") + b"[REDACTED]" + worker + ending.replace(b"Player", b"[REDACTED]")
                self.assertEqual(self.run_tool(raw, options=("--scope", "all")).stdout, expected)
                self.assertEqual(self.run_tool(raw, options=("--redact-username", "Player")).stdout, raw.replace(b"Player", b"[REDACTED]"))
        two_workers = source + host.replace(b", status: reject", WORKER + b", status: reject") + WORKER + ending
        self.assertEqual(self.run_tool(two_workers).stdout, two_workers)
        self.assertEqual(self.run_tool(two_workers, options=("--scope", "all"), expected=1).stdout, b"")

    def test_ambiguous_rejections_require_safe_interpretations(self):
        start = WARN + b"src: 192.0.2.30:51024, type: game, vhost: x, status: abort_short"
        boundary = b", status: reject_vhostinvalid, username: Player"
        ambiguous = start + boundary + boundary
        for options in (("--scope", "all"), ("--redact-domain", "x"), ("--redact-username", "Player")):
            with self.subTest(options=options):
                self.assertEqual(self.run_tool(ambiguous + b"\n", options=options, expected=1).stdout, b"")
        split = ambiguous.replace(b"192.0.2.30:51024", b"192.0.2.30, src_port: 51024, src_family: ipv4")
        for line in (ambiguous + b", dst: 198.51.100.2:25565, status: reject_dstnoconnect, username: Player\n",
                     split + b", dst: upstream.example, dst_port: 25565, dst_family: ipv4" + WORKER + b", status: reject_seedoverflow, username: Player\n"):
            with self.subTest(line=line):
                result = self.run_tool(INFO + ROUTE + ACCEPT + line, expected=1)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"line 2: ambiguous access record", result.stderr)

    def test_refuses_ambiguous_accept_without_writing_the_record(self):
        for port, worker in ((b"25565", WORKER.replace(b"/37", b"/38")), (b"25566", WORKER)):
            with self.subTest(port=port, worker=worker):
                raw = INFO + ROUTE + WORKER + ACCEPT.rstrip(b"\n") + b", dst: extra.example:" + port + worker + ACCEPT
                result = self.run_tool(raw, expected=1)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"line 1: ambiguous access record", result.stderr)

    def test_refuses_ambiguous_warn_record_selected_for_redaction(self):
        rejected = WARN + ROUTE + WORKER + b", status: reject_dstnoconnect, username: Player"
        ending = b", dst: extra.example:25565" + WORKER + ACCEPT.replace(b"status: accept", b"status: reject_seedoverflow")
        result = self.run_tool(rejected + ending, expected=1)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"line 1: ambiguous access record", result.stderr)

    def test_refuses_unrecognized_accept_without_writing_the_record(self):
        records = (
            INFO + ROUTE + WORKER + b", status: accept, usern",
            INFO + ROUTE.replace(b"type: game", b"type: motd") + b", status: accept, other: private\n",
        )
        for raw in records:
            with self.subTest(raw=raw):
                result = self.run_tool(raw, expected=1)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"line 1: unrecognized access record", result.stderr)

    def test_refuses_malformed_session_ending_without_writing_the_record(self):
        raw = WARN + b"src: 192.0.2.14:51024, type: game" + WORKER + b", status: disconnect, reason: error, username: private\n"
        result = self.run_tool(raw, expected=1)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"line 1: unrecognized session ending", result.stderr)

    def test_refuses_endings_with_missing_or_damaged_fields(self):
        source = b"src: 192.0.2.14:51024"
        records = (
            INFO + source + b", type: game, status: disconnect, reason: closed\n",
            WARN + source + b", status: worker_exit, signal: SIGKILL\n",
            WARN + source + WORKER + b", truncated: yes, status: worker_exit, reason: unknown\n",
            INFO + source + b", type: game" + WORKER + b", status: disconnect,reason: closed\n",
            WARN + b"src:192.0.2.14:51024" + WORKER + b", status: worker_exit, signal: SIGKILL\n",
            WARN.rstrip(b" ") + source + WORKER + b", status: worker_exit, reason: unknown\n",
        )
        for raw in records:
            with self.subTest(raw=raw):
                result = self.run_tool(raw, expected=1)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"line 1:", result.stderr)

    def test_later_parse_error_does_not_output_earlier_records(self):
        earlier = WARN + b"src: 192.0.2.14:51024, status: abort_init\n"
        ending = WARN + b"src: 192.0.2.14:51024, status: worker_exit, signal: SIGKILL\n"
        result = self.run_tool(earlier + INFO + ROUTE + WORKER + ACCEPT + ending, expected=1)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"line 3:", result.stderr)

    def test_refuses_accept_at_warn_level(self):
        result = self.run_tool(WARN + ROUTE + WORKER + ACCEPT, expected=1)
        self.assertEqual(result.stdout, b"")

    def test_session_ending_levels(self):
        source = b"src: 192.0.2.14:51024"
        disconnect = b", type: game" + WORKER + b", status: disconnect, reason: "
        worker_exit = WORKER + b", status: worker_exit, "
        endings = (
            (disconnect + b"closed", (INFO,)),
            (disconnect + b"idle", (INFO,)),
            (disconnect + b"error, errno: ECONNRESET", (WARN,)),
            (worker_exit + b"exit_code: 0", (INFO,)),
            (worker_exit + b"exit_code: 1", (WARN,)),
            (worker_exit + b"reason: unknown", (WARN,)),
            (worker_exit + b"signal: SIGKILL", (WARN,)),
            *((worker_exit + b"signal: " + signal, (INFO, WARN)) for signal in (b"SIGINT", b"SIGTERM", b"2", b"15")),
            (worker_exit + b"exit_code: 256", ()),
        )
        valid = []
        for detail, allowed in endings:
            for level in (INFO, WARN, CRIT):
                record = level + source + detail + b"\n"
                if level in allowed:
                    valid.append(record)
                else:
                    with self.subTest(detail=detail, level=level):
                        self.assertEqual(self.run_tool(record, expected=1).stdout, b"")
        data = b"".join(valid)
        self.assertEqual(self.run_tool(data).stdout, data.replace(source, b"src: [REDACTED]:51024"))

    def test_reads_gzip_by_content_from_file_or_stdin(self):
        compressed = gzip.compress(INFO + ROUTE + ACCEPT)
        expected = INFO + REDACTED_ROUTE + REDACTED_ACCEPT
        self.assertEqual(self.run_tool(compressed).stdout, expected)
        with tempfile.TemporaryDirectory(prefix="mcrelay-redaction-test-") as directory:
            path = Path(directory) / "archive"
            path.write_bytes(compressed)
            self.assertEqual(self.run_tool(source=path).stdout, expected)
            self.assertEqual(path.read_bytes(), compressed)

    def test_requires_both_gzip_magic_bytes(self):
        for data in (b"\x1f", b"\x1fplain text\n"):
            with self.subTest(data=data):
                self.assertEqual(self.run_tool(data).stdout, data)

    def test_reads_gzip_with_header_written_in_fragments(self):
        compressed = gzip.compress(INFO + ROUTE + ACCEPT)
        with subprocess.Popen([sys.executable, str(TOOL), "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            process.stdin.write(compressed[:1])
            process.stdin.flush()
            output, diagnostics = process.communicate(compressed[1:], timeout=5)
        self.assertEqual(process.returncode, 0, diagnostics)
        self.assertEqual(output, INFO + REDACTED_ROUTE + REDACTED_ACCEPT)

    def test_forced_ips_and_networks_without_accept(self):
        raw = (INFO + b"Binding on 2001:DB8:1::1 port 25565\n"
               + WARN + b"src: 192.0.2.14:45000, status: abort_init\n"
               + INFO + b"address:192.0.2.140 [::ffff:c000:20e]:45000 2001:db8:2::1 2001:db8::192.0.2.14\n"
               + INFO + b"198.51.100.0 198.51.100.3 198.51.100.4 203.0.113.7\n")
        expected = (INFO + b"Binding on [REDACTED] port 25565\n"
                    + WARN + b"src: [REDACTED]:45000, status: abort_init\n"
                    + INFO + b"address:192.0.2.140 [REDACTED]:45000 2001:db8:2::1 2001:db8::192.0.2.14\n"
                    + INFO + b"[REDACTED] [REDACTED] 198.51.100.4 [REDACTED]\n")
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first"
            second = Path(directory) / "second"
            first.write_bytes(b"# Local addresses\r\n\r\n198.51.100.0/30  # LAN\r\n")
            second.write_bytes(b"::ffff:203.0.113.7\n")
            options = ("--redact-ip", "192.0.2.14", "--redact-file", first, "--redact-ip", "2001:db8:1::/64", "--redact-file", second)
            self.assertEqual(self.run_tool(raw, options=options).stdout, expected)

    def test_forced_rule_overrides_indexing_and_keep_options(self):
        raw = (INFO + b"peer: 192.0.2.1:41234, proxy: accepted_trusted, src: 192.0.2.2:51024, type: game, "
               b"vhost: 192.0.2.3, dst: 192.0.2.4:25565, status: accept, username: 192.0.2.5\n")
        expected = INFO + b"peer: [REDACTED]:41234, proxy: accepted_trusted, " + REDACTED_ROUTE + REDACTED_ACCEPT
        options = ("--redact-ip", "192.0.2.0/24", "--mask", "indexed")
        keep = ("--keep-client-ips", "--keep-peer-ips", "--keep-backends", "--keep-vhosts", "--keep-usernames", "--no-global-client-mask")
        for extra in ((), keep):
            with self.subTest(extra=extra):
                self.assertEqual(self.run_tool(raw, options=options + extra).stdout, expected)

    def test_invalid_rules_never_disclose_input_or_rule_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rules"
            path.write_bytes(b"192.0.2.0/24\n192.0.2.14/99\n")
            for options in (("--redact-ip", "192.0.2.14/24"), ("--redact-ip", "192.0.2.14:443"), ("--redact-file", path), ("--redact-file", path.with_name("missing"))):
                with self.subTest(options=options):
                    result = self.run_tool(INFO + ROUTE + ACCEPT, options=options, expected=1)
                    self.assertEqual(result.stdout, b"")
                    self.assertNotIn(b"192.0.2.14", result.stderr)

    def test_forced_name_rules_match_whole_fields_even_on_rejections(self):
        rejected = WARN + ROUTE + WORKER + b", status: reject_dstnoresolve, username: Player\n"
        accept = INFO + ROUTE + WORKER + ACCEPT
        other = accept.replace(b"play.example", b"other.play.example").replace(b"upstream.example", b"upstream.example.org").replace(b"Player", b"Player2")
        diagnostic = INFO + b"Player play.example upstream.example\n"
        raw = rejected + accept + other + diagnostic
        expected = (rejected + accept).replace(b"play.example", b"[REDACTED]").replace(b"upstream.example", b"[REDACTED]").replace(b"Player", b"[REDACTED]")
        options = ("--keep-client-ips", "--keep-vhosts", "--keep-backends", "--keep-usernames", "--mask", "indexed",
                   "--redact-domain", "PLAY.EXAMPLE.", "--redact-domain", "upstream.example", "--redact-username", "player")
        self.assertEqual(self.run_tool(raw, options=options).stdout, expected + other + diagnostic)

    def test_forced_names_match_daemon_escapes_and_copied_fields(self):
        route = ROUTE.replace(b"play.example", br"\xc3\xa4.example").replace(b"upstream.example", br"edge\\1.example")
        raw = INFO + route + WORKER + ACCEPT.replace(b"Player", br"\xc3\x84nne")
        keep = ("--keep-usernames", "--keep-vhosts", "--keep-backend-names")
        for user, host, backend in (("Änne", "ä.EXAMPLE.", r"edge\1.example"), (r"\xc3\x84nne", r"\xc3\xa4.example", r"edge\\1.example")):
            with self.subTest(user=user):
                options = keep + ("--redact-username", user, "--redact-domain", host, "--redact-domain", backend)
                self.assertEqual(self.run_tool(raw, options=options).stdout, INFO + REDACTED_ROUTE + WORKER + REDACTED_ACCEPT)

    def test_forced_usernames_match_control_bytes_and_raw_input(self):
        for name, logged in (("Änne", "Änne".encode()), (r"Bob\1", br"Bob\\1"), (b"x\t\r\n\x1f\x7f\xff", br"x\t\r\n\x1f\x7f\xff")):
            with self.subTest(name=name):
                accept = INFO + ROUTE + WORKER + ACCEPT.replace(b"Player", logged)
                result = self.run_tool(accept, options=("--keep-usernames", "--redact-username", name))
                self.assertEqual(result.stdout, INFO + REDACTED_ROUTE + WORKER + REDACTED_ACCEPT)

    def test_explicit_network_accepts_mapped_cidr_and_preserves_boundaries(self):
        raw = INFO + b"192.0.2.0 [::ffff:192.0.2.255]:80 192.0.3.0 2001:db8::1 2001:db8::2\n"
        options = ("--redact-network", "::ffff:192.0.2.0/120", "--redact-network", "2001:db8::/127")
        self.assertEqual(self.run_tool(raw, options=options).stdout, INFO + b"[REDACTED] [REDACTED]:80 192.0.3.0 [REDACTED] 2001:db8::2\n")
        for option, value in (("--redact-network", "192.0.2.1"), ("--redact-username", ""), ("--redact-domain", ".")):
            self.assertEqual(self.run_tool(raw, options=(option, value), expected=1).stdout, b"")

    def test_covering_ipv6_networks_mask_mapped_literals_but_not_plain_ipv4(self):
        raw = WARN + b"src: [::ffff:192.0.2.14]:51111, status: abort_init\n"
        raw += INFO + b"Addresses 192.0.2.14 127.0.0.1 ::FFFF:c000:20e 2001:db8::1\n"
        mapped = raw.replace(b"[::ffff:192.0.2.14]", b"[REDACTED]").replace(b"::FFFF:c000:20e", b"[REDACTED]")
        for cidr, expected in (("::/0", mapped.replace(b"2001:db8::1", b"[REDACTED]")), ("::/64", mapped), ("::/80", mapped),
                               ("::fffe:0:0/95", mapped), ("::/95", raw), ("::ffff:0:0/96", mapped.replace(b"192.0.2.14", b"[REDACTED]").replace(b"127.0.0.1", b"[REDACTED]"))):
            with self.subTest(cidr=cidr):
                self.assertEqual(self.run_tool(raw, options=("--redact-network", cidr)).stdout, expected)

    def test_covering_ipv6_rule_precedes_indexed_aliases_and_keep_flags(self):
        raw = INFO + b"src: ::ffff:c000:20e, src_port: 51024, src_family: ipv6, type: game, vhost: play.example, "
        raw += b"dst: upstream.example, dst_port: 25565, dst_ip: ::ffff:192.0.2.14, dst_family: ipv6" + WORKER + ACCEPT
        expected = raw.replace(b"::ffff:c000:20e", b"[REDACTED]").replace(b"::ffff:192.0.2.14", b"[REDACTED]")
        options = ("--mask", "indexed", "--keep-backends", "--keep-usernames", "--keep-vhosts", "--redact-ip", "::/80")
        for extra in ((), ("--keep-client-ips",)):
            with self.subTest(extra=extra):
                self.assertEqual(self.run_tool(raw, options=options + extra).stdout, expected)

    def test_forced_ip_distinguishes_legacy_port_from_ipv6_in_diagnostics(self):
        diagnostic = INFO + b"probe, dst: 2001:db8::20, next, dst: 2001:db8::20:443, end\n"
        old = WARN + ROUTE.replace(b"upstream.example:25565", b"2001:db8::20:443") + b", status: reject_dstnoresolve, username: Player\n"
        expected = diagnostic.replace(b"2001:db8::20,", b"[REDACTED],") + old.replace(b"2001:db8::20:", b"[REDACTED]:")
        self.assertEqual(self.run_tool(diagnostic + old, options=("--redact-ip", "2001:db8::20")).stdout, expected)

    def test_global_rules_never_publish_a_truncated_gzip(self):
        truncated = gzip.compress(INFO + ROUTE + ACCEPT)[:-3]
        self.assertEqual(self.run_tool(truncated, options=("--scope", "all", "--mask", "indexed", "--redact-ip", "192.0.2.14"), expected=1).stdout, b"")

    def test_indexed_masks_reserve_existing_numbers(self):
        old = INFO + REDACTED_ROUTE.replace(b"[REDACTED]:51024", b"[CLIENT-1]:51024") + ACCEPT.replace(b"Player", b"[USER-2]")
        first = INFO + ROUTE + ACCEPT
        second = first.replace(b"192.0.2.14", b"192.0.2.15").replace(b"Player", b"Other")
        result = self.run_tool(first + old + second, options=("--mask", "indexed")).stdout.splitlines(keepends=True)
        self.assertEqual(result[1], old)
        self.assertIn(b"[CLIENT-2]:51024", result[0])
        self.assertIn(b"[USER-1]", result[0])
        self.assertIn(b"[CLIENT-3]:51024", result[2])
        self.assertIn(b"[USER-3]", result[2])

    def test_indexed_masks_reserve_aliases_outside_selected_fields(self):
        earlier = WARN + b"src: [CLIENT-1]:51111, status: abort_init\n"
        later = INFO + b"Connections from [CLIENT-2]:57200 for [USER-1] via [BACKEND-1] and [BACKEND-3]\n"
        current = INFO + ROUTE + WORKER + ACCEPT
        expected = INFO + b"src: [CLIENT-3]:51024, type: game, vhost: [VHOST-1], dst: [BACKEND-2]:25565" + WORKER + ACCEPT.replace(b"Player", b"[USER-2]")
        for scope in ("accepted", "all"):
            with self.subTest(scope=scope):
                raw = gzip.compress(earlier + current) + gzip.compress(later)
                result = self.run_tool(raw, options=("--scope", scope, "--mask", "indexed"))
                self.assertEqual(result.stdout, earlier + expected + later)

    def test_indexed_masks_reuse_values_across_formats_and_rotations(self):
        legacy = INFO + b"peer: [2001:db8::1]:41234, proxy: accepted_trusted, " + ROUTE + ACCEPT
        split = (INFO + b"peer: 2001:0db8::1, peer_port: 41234, peer_family: ipv6, proxy: accepted_trusted, "
                 b"src: ::ffff:c000:20e, src_port: 51025, src_family: ipv6, type: game, vhost: play.example, "
                 b"dst: upstream.example, dst_port: 25565, dst_ip: 2001:db8::20, dst_family: ipv6" + WORKER + ACCEPT)
        other = INFO + b"src: 192.0.2.15:51024, type: game, vhost: other.example, dst: 2001:db8::20:25565, status: accept, username: Pat\n"
        expected = (legacy + split + other).replace(b"[2001:db8::1]", b"[PEER-1]").replace(b"2001:0db8::1", b"[PEER-1]")
        expected = expected.replace(b"192.0.2.14", b"[CLIENT-1]").replace(b"::ffff:c000:20e", b"[CLIENT-1]").replace(b"192.0.2.15", b"[CLIENT-2]")
        expected = expected.replace(b"play.example", b"[VHOST-1]").replace(b"other.example", b"[VHOST-2]").replace(b"upstream.example", b"[BACKEND-1]")
        expected = expected.replace(b"2001:db8::20", b"[IP-1]").replace(b"Player", b"[USER-1]").replace(b"Pat", b"[USER-2]")
        options = ("--mask", "indexed")
        result = self.run_tool(gzip.compress(legacy) + gzip.compress(split + other), options=options).stdout
        self.assertEqual(result, expected)
        self.assertEqual(self.run_tool(result, options=options).stdout, expected)

    def test_indexed_client_mask_wins_over_retained_fields(self):
        before = WARN + b"src: 192.0.2.14:51023, status: abort_init\n"
        accept = INFO + b"peer: [::ffff:c000:20e]:51024, proxy: accepted_trusted, " + ROUTE.replace(b"upstream.example", b"192.0.2.14") + ACCEPT
        diagnostic = INFO + b"address:192.0.2.14\n"
        raw = before + accept + diagnostic
        expected = raw.replace(b"192.0.2.14", b"[CLIENT-1]").replace(b"[::ffff:c000:20e]", b"[CLIENT-1]")
        options = ("--mask", "indexed", "--keep-peer-ips", "--keep-backends", "--keep-vhosts", "--keep-usernames")
        self.assertEqual(self.run_tool(raw, options=options).stdout, expected)


if __name__ == "__main__":
    unittest.main()
