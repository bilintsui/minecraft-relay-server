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
    def run_tool(self, data=None, source="-", expected=0):
        result = subprocess.run([sys.executable, str(TOOL), str(source)], input=data, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertEqual(bool(result.stderr), bool(expected), result.stderr)
        return result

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


if __name__ == "__main__":
    unittest.main()
