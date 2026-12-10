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
