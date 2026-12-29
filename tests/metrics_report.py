#!/usr/bin/env python3
"""Consumer regressions using anonymized snapshots from a production archive."""

import csv
import gzip
import importlib.util
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "metrics-report.py"
FIXTURES = ROOT / "tests" / "fixtures" / "metrics"
DATA = (FIXTURES / "rotation-1.log").read_bytes() + (FIXTURES / "rotation-2.log").read_bytes()
METRICS = [line for line in DATA.splitlines(keepends=True) if b"] [INFO] metrics schema=1 " in line]
BATCHES = [b"".join(METRICS[index:index + 48]) for index in range(0, len(METRICS), 48)]
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("metrics_report", TOOL)
REPORT = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = REPORT
SPEC.loader.exec_module(REPORT)

LIMIT_COUNTER_ROWS = (
    ("attempt", "qtype", ("a", "aaaa", "srv"), ("response_limit", "orphan_response_limit")),
    ("cache", "qtype", ("a", "aaaa", "srv", "other"),
     ("acquire_reference_limit", "acquire_entry_limit", "acquire_id_limit", "acquire_owned_byte_limit", "publish_limit")),
    ("assembly", "qtype", ("a", "aaaa", "srv"), ("create_limit", "terminal_limit")),
    ("route", "request_mode", ("short", "worker"), ("outcome_limit",)),
)
LIMITS = {
    "listener.connection_limit": 336,
    "listener.worker_limit": 256,
    "capacity/storage.cache_entry_limit": 16384,
    "capacity/storage.cache_owned_byte_limit": 67108864,
    "capacity/storage.cache_result_byte_limit": 262144,
    "capacity/storage.assembly_owned_byte_limit": 1048576,
    "capacity/supervisor.job_limit": 4096,
    "capacity/supervisor.interactive_reserve": 256,
    "capacity/supervisor.helper_limit": 2,
}

SESSION = "2a9b84f4-7a50-46e9-bf59-25000a52651a/37"
NEXT_SESSION = "badc111e-e494-48f1-955b-be9737947c18/37"
PROXIED_SRC = "peer: [::1]:41234, proxy: accepted_trusted, src: 192.0.2.11:51025"
GAME_ROUTE = ", type: game, vhost: play.example, dst: 192.0.2.20:25565"
LOGIN_NAME = ", username: Alex"


def worker_record(status, fields="", suffix="", session=SESSION, pid=18432, time="2026-12-07 15:00:00 UTC+08:00", source="src: 192.0.2.10:51024", level="INFO"):
    identity = ", session: " + session if session is not None else ""
    return "[{}] [{}] {}{}, worker_pid: {}{}, status: {}{}\n".format(time, level, source, fields, pid, identity, status, suffix).encode("ascii")


def backend_record(session, dst="play.example", port=25565, family="ipv4", attempts=None, targets=None, status="accept", kind="game"):
    setup = ", type: " + kind
    if status != "reject_rewritefailed":
        setup += ", vhost: front.example"
    setup += ", dst: " + dst
    if port is not None:
        setup += f", dst_port: {port}, dst_family: {family}, dst_candidates: dual"
    if attempts is not None:
        setup += f", attempts: {attempts}, connect_ms: 260"
    if targets is not None:
        setup += f", srv_targets: {targets}"
    return worker_record(status, setup, LOGIN_NAME, session=session, source="src: 192.0.2.10, src_port: 51024, src_family: ipv4", level="INFO" if status == "accept" else "WARN")


def extend_row(batch, *selectors, **fields):
    lines = batch.splitlines(keepends=True)
    index, = (i for i, line in enumerate(lines) if all(part in line for part in selectors))
    suffix = "".join(" {}={}".format(key, value) for key, value in fields.items()).encode("ascii")
    lines[index] = lines[index].rstrip(b"\n") + suffix + b"\n"
    return b"".join(lines)


def replace_fields(batch, selector, **updates):
    lines = batch.splitlines(keepends=True)
    matches = 0
    for index, line in enumerate(lines):
        if selector in line:
            matches += 1
            text = line.decode("ascii")
            for key, value in updates.items():
                text, count = re.subn(r"(?<= )" + re.escape(key) + r"=[^ \n]+", "{}={}".format(key, value), text)
                if count != 1:
                    raise AssertionError((selector, key, count))
            lines[index] = text.encode("ascii")
    if matches != 1:
        raise AssertionError((selector, matches))
    return b"".join(lines)


def periodic_batch(sequence, **meta):
    batch = BATCHES[3].replace(b" seq=2 ", b" seq=%d " % sequence)
    meta.setdefault("uptime_ms", (sequence - 1) * 900000 + 152)
    return replace_fields(batch, b" family=meta ", **meta)


def limit_counters(batch, value):
    labels = []
    for family, dimension, values, keys in LIMIT_COUNTER_ROWS:
        for item in values:
            selector = (" family={} instance=101-1000-0 {}={} ".format(family, dimension, item)).encode("ascii")
            updates = dict.fromkeys(keys, value)
            if family == "route":
                line = next(line for line in batch.splitlines() if selector in line)
                fields = dict(token.split("=", 1) for token in line.decode().split() if "=" in token)
                updates["requests_started"] = min((1 << 64) - 1, int(fields["requests_started"]) + value - int(fields["outcome_limit"]))
            batch = replace_fields(batch, selector, **updates)
            labels.extend("{}/{}.{}".format(family, item, key) for key in keys)
    return batch, labels


def histogram(batch, name, count, total, bucket):
    selector = (" name=" + name + " ").encode("ascii")
    selector += b"qtype=a "
    line = next(line for line in batch.splitlines() if selector in line)
    fields = dict(token.split("=", 1) for token in line.decode().split() if "=" in token)
    updates = {}
    for key in fields:
        if key.startswith("le_"):
            updates[key] = count if key == "le_inf" or int(key[3:]) >= bucket else 0
        elif key == "count":
            updates[key] = count
        elif key.startswith("sum_"):
            updates[key] = total
        elif key == "sample_errors":
            updates[key] = 0
    return replace_fields(batch, selector, **updates)


class FragmentedInput(io.RawIOBase):
    def __init__(self, data):
        super().__init__()
        self.data = data
        self.offset = 0

    def readable(self):
        return True

    def readinto(self, target):
        size = min(len(target), len(self.data) - self.offset, 1 if self.offset == 0 else len(target))
        target[:size] = self.data[self.offset:self.offset + size]
        self.offset += size
        return size


class FailingInput(io.RawIOBase):
    def readable(self):
        return True

    def readinto(self, target):
        raise OSError("injected detection failure")


class MetricsReportTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="mcrelay-metrics-report-test-")
        self.root = Path(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()

    def run_tool(self, data=None, paths=None, stdin=None, format="json", expected=0, extra=()):
        if paths is None:
            path = self.root / "input.log"
            path.write_bytes(DATA if data is None else data)
            paths = [path]
        result = subprocess.run([sys.executable, str(TOOL), "--format", format, *extra, *map(str, paths)], input=stdin,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
        self.assertEqual(result.returncode, expected, result.stderr.decode() + result.stdout.decode()[:1000])
        self.assertNotIn(b"Traceback", result.stderr)
        return json.loads(result.stdout) if format == "json" and expected != 2 else result

    def test_select_after_startup_and_inclusive_bounds(self):
        banner = b"[2020-01-01 08:45:19 UTC+08:00] [INFO] Starting mcrelay v1.3-alpha+abcdef0 on PID 102...\n"
        logs = banner + DATA + periodic_batch(3).replace(b"09:00:19", b"09:15:19")
        bounds = ("--instance", "102-2000-0", "--since", "2020-01-01T01:00:19z", "--until", "2020-01-01 09:15:19 UTC+08:00")
        report = self.run_tool(logs, extra=("--intervals",) + bounds)
        self.assertEqual(report["counts"]["complete_snapshots"], 5)
        self.assertEqual(report["selection"]["complete_snapshots"], 2)
        pair, = report["intervals"]
        self.assertEqual((pair["first"]["seq"], pair["last"]["seq"], pair["version"]), (2, 3, "v1.3-alpha+abcdef0"))
        self.assertEqual(report["instances"][0]["counter_deltas"]["listener.accepted_total"], 0)
        for end in ("2020-01-01T01:00:19Z", "2020-01-01T09:00:19+08:00"):
            one = self.run_tool(logs, extra=bounds[:-1] + (end,))
            self.assertEqual(one["selection"]["complete_snapshots"], 1)

    def test_window_counters_and_pairs_across_gap(self):
        frames = [replace_fields(periodic_batch(seq), b" family=listener ", accepted_total=value) for seq, value in ((1, 100), (2, 150), (4, 300), (5, 350))]
        report = self.run_tool(b"".join(frames), expected=1, extra=("--intervals", "--instance", "102-2000-0"))
        key = "listener.accepted_total"
        self.assertEqual(report["instances"][0]["counter_deltas"][key], 250)
        self.assertEqual(report["instances"][0]["sequence_gaps"], 1)
        self.assertEqual([item["counter_deltas"][key] for item in report["intervals"]], [50, 50])

    def test_window_rejects_impossible_dial_delta_across_gap(self):
        def frame(seq, fallback):
            return extend_row(periodic_batch(seq), b" family=route ", b" request_mode=short ", dial_multiple=10, dial_fallback_ok=fallback)

        for flags in ((), ("--intervals",), ("--instance", "102-2000-0")):
            with self.subTest(flags=flags):
                report = self.run_tool(frame(1, 0) + frame(3, 4), extra=flags, expected=1)
                self.assertEqual(report["errors"], {"sequence_gap": 1, "invalid_dial_delta": 1})
                for deltas in (report["instances"][0]["counter_deltas"], report["aggregate_counter_deltas"]):
                    self.assertIsNone(deltas["route/short.dial_fallback_ok"])
                    self.assertEqual(deltas["route/short.dial_multiple"], 0)
                if "--intervals" in flags:
                    self.assertEqual(report["intervals"], [])

    def test_failover_delta_across_gap_does_not_taint_next_pair(self):
        def frame(seq, multiple, started):
            data = extend_row(periodic_batch(seq), b" family=route ", b" request_mode=worker ", dial_multiple=multiple)
            return extend_row(data, b" name=route_ms request_mode=worker ", srv_failover_started=started)

        earlier = frame(1, 5, 3).replace(b"09:00:19", b"08:30:19")
        logs = earlier + frame(3, 6, 5) + frame(4, 7, 6).replace(b"09:00:19", b"09:15:19")
        key = "histogram/route_ms/worker.srv_failover_started"
        for flags, total in (((), None), (("--since", "2020-01-01T09:00:19+08:00"), 1)):
            with self.subTest(flags=flags):
                report = self.run_tool(logs, extra=("--intervals",) + flags, expected=1)
                self.assertEqual(report["errors"], {"sequence_gap": 1, "invalid_dial_delta": 1})
                self.assertEqual(report["aggregate_counter_deltas"][key], total)
                pair, = report["intervals"]
                self.assertEqual((pair["first"]["seq"], pair["last"]["seq"], pair["counter_deltas"][key]), (3, 4, 1))

    def test_window_validation_is_separate_from_input_diagnostics(self):
        earlier = periodic_batch(1, missed_intervals=7).replace(b"09:00:19", b"08:45:19")
        logs = earlier + periodic_batch(2) + periodic_batch(3, missed_intervals=1)
        report = self.run_tool(logs, extra=("--since", "2020-01-01T09:00:19+08:00"), expected=1)
        self.assertIn("counter_decreased", report["errors"])
        self.assertEqual(report["instances"][0]["counter_deltas"]["meta.missed_intervals"], 1)
        logs = periodic_batch(1) + periodic_batch(2).replace(b"09:00:19", b"08:45:19") + periodic_batch(3)
        report = self.run_tool(logs, extra=("--intervals", "--since", "2020-01-01T09:00:19+08:00"))
        self.assertEqual(report["intervals"], [])
        self.assertIsNone(report["instances"][0]["span_seconds"])
        self.assertIsNone(report["instances"][0]["counter_deltas"]["listener.accepted_total"])
        self.assertIn("window_clock_reversed", report["warnings"])

    def test_selector_errors_and_absent_time(self):
        for extra in (("--since", "2020-01-01T00:00:00"), ("--until", "not-a-date"), ("--instance", "102"),
                      ("--since", "2020-01-02T00:00:00Z", "--until", "2020-01-01T00:00:00Z"), ("--sessions", "--instance", "102-2000-0")):
            self.run_tool(extra=extra, expected=2)
        result = self.run_tool(extra=("--instance", "999-1-1"), expected=1)
        self.assertIn("no_matching_snapshots", result["errors"])
        missing = BATCHES[3].replace(b"2020-01-01 09:00:19 UTC+08:00", b"")
        result = self.run_tool(missing, extra=("--since", "2019-01-01T00:00:00Z"), expected=1)
        self.assertIn("missing_window_time", result["warnings"])
        self.assertFalse(result["instances"])

    def test_review_one_week(self):
        hour = 3600000
        data = BATCHES[2] + b"".join(periodic_batch(n, uptime_ms=(n - 1) * hour + 152) for n in range(2, 170))
        flags = ("--review", "--cadence", "3600")
        review = self.run_tool(data, extra=flags)
        self.assertEqual((review["mode"], review["review_schema"]), ("review", 1))
        result, = review["instances"]
        self.assertEqual(result["delivery"]["verdict"], "PASS")
        self.assertEqual(result["delivery"]["intervals"], 168)
        self.assertEqual(result["span_seconds"], 604800)
        late = self.run_tool(data + BATCHES[3].splitlines(keepends=True)[0], extra=flags, expected=1)
        self.assertEqual(late["instances"][0]["delivery"]["verdict"], "REVIEW")
        self.assertIn("out_of_order_sequence", late["instances"][0]["delivery"]["reasons"])
        check = self.run_tool(data[:data.index(b" seq=169 ")].rsplit(b"\n", 1)[0] + b"\n", extra=flags)
        self.assertEqual(check["instances"][0]["delivery"]["verdict"], "INCOMPLETE")

    def test_review_input_diagnostics_do_not_cross_instance_or_window(self):
        late = BATCHES[2].splitlines(keepends=True)[0]
        for selector in (("--instance", "101-1000-0"), ("--since", "2020-01-01T09:00:19+08:00")):
            report = self.run_tool(DATA + late, extra=("--review",) + selector, expected=1)
            self.assertIn("out_of_order_sequence", report["errors"])
            self.assertNotIn("out_of_order_sequence", report["instances"][0]["delivery"]["reasons"])
        report = self.run_tool(BATCHES[2] + periodic_batch(2, reason="startup"), extra=("--review",))
        self.assertIn("unexpected_startup", report["instances"][0]["delivery"]["reasons"])

    def test_review_rules(self):
        def verdict(count=201, cadence=3600, **meta):
            state = REPORT.Instance("1-2-3", None, None, count=count, periodic_pairs=count - 1 - meta.get("missed_intervals", 0))
            state.first = REPORT.Batch(1, {}, None, rows={("meta",): {"uptime_ms": 0}})
            state.last = REPORT.Batch(count, {}, None, rows={("meta",): {"uptime_ms": 720000000}})
            item = {"counter_deltas": {"meta." + key: meta.get(key, 0) for key in REPORT.DELIVERY}, "span_seconds": 720000}
            return REPORT.delivery_review(item, state, cadence)

        self.assertEqual(verdict(missed_intervals=2)["verdict"], "PASS")
        self.assertEqual(verdict(missed_intervals=3)["verdict"], "FAIL")
        self.assertEqual(verdict(count=167)["verdict"], "INCOMPLETE")
        self.assertEqual(verdict(count=168)["verdict"], "REVIEW")
        self.assertEqual(verdict(cadence=None)["verdict"], "INCOMPLETE")
        self.assertEqual(verdict(cadence=3601)["verdict"], "FAIL")
        self.assertEqual(verdict(logger_errors=1)["verdict"], "REVIEW")
        self.assertEqual(verdict(scheduler_failures=None)["verdict"], "INCOMPLETE")
        for field in ("scheduler_failures", "format_drops"):
            self.assertEqual(verdict(**{field: 1})["verdict"], "FAIL")

    def test_review_before_first_expected_tick(self):
        def frame(seq, minute, missed=0):
            data = periodic_batch(seq, uptime_ms=minute * 60000, missed_intervals=missed)
            return data.replace(b"09:00:19", b"09:%02d:19" % minute)

        def review(data, *flags):
            report = self.run_tool(data, extra=("--review",) + flags)
            return report["instances"][0]["delivery"]

        cadence = ("--cadence", "3600")
        first = frame(1, 0)
        regular = first + frame(2, 5)
        for data in (first, regular):
            check = review(data, *cadence)
            self.assertEqual((check["expected_ticks"], check["verdict"]), (0, "INCOMPLETE"))
            self.assertNotIn("check_cadence", check["reasons"])

        mismatch = review(regular + frame(3, 10) + frame(4, 15), *cadence)
        self.assertEqual((mismatch["expected_ticks"], mismatch["periodic_intervals"], mismatch["verdict"]), (0, 3, "INCOMPLETE"))
        self.assertIn("check_cadence", mismatch["reasons"])

        missed = first + frame(2, 10, missed=1)
        failure = review(missed, *cadence)
        self.assertEqual((failure["expected_ticks"], failure["verdict"]), (0, "FAIL"))
        for reason in ("missed_over_one_percent", "check_cadence", "less_than_seven_days"):
            self.assertIn(reason, failure["reasons"])

        unknown = review(missed)
        self.assertIsNone(unknown["expected_ticks"])
        self.assertEqual(unknown["verdict"], "INCOMPLETE")
        self.assertIn("missing_cadence", unknown["reasons"])
        self.assertNotIn("missed_over_one_percent", unknown["reasons"])
        self.assertNotIn("check_cadence", unknown["reasons"])

    def test_review_reload_and_delivery_evidence(self):
        notices = b"".join(b"[2020-01-01 08:55:00 UTC+08:00] [INFO] " + line + b"\n" for line in REPORT.RELOADS)
        data = BATCHES[2] + notices + BATCHES[3] + periodic_batch(3, reason="reconfigure") + periodic_batch(4, reason="disable", format_drops=1)
        flags = ("--review", "--cadence", "900")
        result = self.run_tool(data, extra=flags)
        check = result["instances"][0]["delivery"]
        self.assertEqual(check["unscoped_reload_notices"], 3)
        self.assertEqual(check["boundary_examples"][1]["seq"], 2)
        self.assertEqual(check["boundary_examples"][1]["reload_notices"], 3)
        self.assertIn("metrics_transition", check["reasons"])
        self.assertIn("format_drops", check["reasons"])
        self.assertEqual(check["verdict"], "FAIL")
        self.assertIn(b"Delivery: FAIL", self.run_tool(data, extra=flags, format="text").stdout)
        row, = csv.DictReader(io.StringIO(self.run_tool(data, extra=flags, format="csv").stdout.decode()))
        self.assertEqual((row["delivery"], row["intervals"]), ("FAIL", "3"))

    def test_review_input_errors(self):
        for flag in ("--intervals", "--sessions"):
            self.run_tool(extra=("--review", flag), expected=2)
        for opts in (("--cadence", "900"), ("--review", "--cadence", "0"), ("--review", "--cadence", "86401")):
            self.run_tool(extra=opts, expected=2)
        self.assertEqual(self.run_tool(gzip.compress(DATA)[:-6], extra=("--review",), expected=2).stdout, b"")
        report = self.run_tool(BATCHES[2] + periodic_batch(4), extra=("--review",), expected=1)
        self.assertIn("sequence_gap", report["instances"][0]["delivery"]["reasons"])

    @staticmethod
    def backlog_frame(seq, pending, completed=0, failed=0, backoff=0, transient=None, **meta):
        extension = {} if transient is None else {"refresh_transient_current": transient}
        return extend_row(periodic_batch(seq, **meta), b" scope=supervisor ", interests_refresh_current=1, refresh_entries_current=16384,
                          refresh_pending_current=pending, refresh_backoff_current=backoff, refresh_completed_total=completed, refresh_failed_total=failed, **extension)

    def backlog_summary(self, data, expected=0):
        instance, = self.run_tool(data, expected=expected, extra=("--review", "--cadence", "900"))["instances"]
        return instance["backlog"]

    def test_review_backlog_thresholds(self):
        for pending, completed, state in (
                ((1, 1, 1), 18, "observed"),
                ((1, 1, 1), 0, "stalled"),
                ((1, 0, 1), 0, "observed"),
                ((9, 8, 9), 2, "observed"),
                ((9, 9, 9), 2, "persistent"),
                ((10, 9, 9), 4, "persistent"),
                ((10, 9, 9), 3, "draining"),
                ((8192, 4592, 992), 7200, "draining"),
                ((1360, 1357, 1362), 7200, "persistent"),
                ((9, 9, 0), 0, "clear")):
            with self.subTest(pending=pending, completed=completed):
                data = b"".join(self.backlog_frame(i + 1, count, i * completed // 2) for i, count in enumerate(pending))
                summary = self.backlog_summary(data)
                self.assertEqual((summary["state"], summary["worst_state"]), (state, state))
                self.assertEqual(summary["latest_window"]["pending_change"], pending[-1] - pending[0])
                self.assertEqual(summary["latest_window"]["failed"], 0)
                self.assertEqual(summary["peak_pending"], max(pending))

    def test_review_backlog_episode_history(self):
        data = b"".join(self.backlog_frame(i, 0 if i == 8 else 20, completed, failed, failed + 1)
                        for i, (completed, failed) in enumerate(((0, 0), (10, 0), (20, 1), (30, 1), (40, 1), (40, 2), (40, 4), (40, 4)), 1))
        summary = self.backlog_summary(data)
        self.assertEqual((summary["state"], summary["worst_state"], summary["persistent_episodes"], summary["stalled_episodes"]), ("clear", "stalled", 1, 1))
        self.assertEqual((summary["last_seq"], summary["completed"], summary["failed"], summary["peak_pending"]), (8, 40, 4, 20))
        self.assertAlmostEqual(summary["completed_per_second"], 40 / 6300)
        span = summary["longest_episode"]
        self.assertEqual((span["state"], span["first_seq"], span["last_seq"], span["span_seconds"]), ("persistent", 1, 6, 4500))
        self.assertEqual((span["completed"], span["failed"], span["backoff_change"]), (40, 2, 2))
        args = ("--review", "--cadence", "900")
        output = self.run_tool(data, extra=args, format="text").stdout
        self.assertIn(b"state=clear", output)
        self.assertIn(b"worst_state=stalled", output)
        row, = csv.DictReader(io.StringIO(self.run_tool(data, extra=args, format="csv").stdout.decode()))
        self.assertEqual((row["backlog_latest_window_state"], row["backlog_longest_episode_last_seq"]), ("clear", "6"))

    def test_review_backlog_shutdown_and_failure_evidence(self):
        data = b"".join(self.backlog_frame(seq, 1, 2, seq * 3, seq) for seq in (1, 2, 3))
        shutdown = self.backlog_frame(4, 0, 2, 9, reason="shutdown")
        summary = self.backlog_summary(data + shutdown)
        self.assertEqual((summary["state"], summary["pending"], summary["backoff"], summary["last_seq"]), ("stalled", 1, 3, 3))
        self.assertEqual((summary["entries"], summary["interests"]), (16384, 1))
        span = summary["latest_window"]
        self.assertEqual((span["failed"], span["completed"], span["backoff_change"]), (6, 0, 2))
        self.assertEqual(span, summary["longest_episode"])

    def test_review_backlog_discontinuities(self):
        frame = self.backlog_frame
        first = frame(1, 12) + frame(2, 12)
        for reason in ("reconfigure", "disable", "startup"):
            self.assertEqual(self.backlog_summary(first + frame(3, 12, reason=reason) + frame(4, 12))["state"], "unknown")
        for message in (b"Configuration reloaded.", b"Local static host table reloaded.", b"Local static host table reloaded automatically."):
            notice = b"[2020-01-01 09:00:19 UTC+08:00] [INFO] " + message + b"\n"
            data = first + frame(3, 12) + notice + frame(4, 12) + frame(5, 12)
            result = self.backlog_summary(data)
            self.assertEqual((result["state"], result["stalled_episodes"]), ("unknown", 1))
            result = self.backlog_summary(data + frame(6, 12))
            self.assertEqual((result["state"], result["stalled_episodes"]), ("stalled", 2))
        self.assertEqual(self.backlog_summary(first + frame(4, 12), expected=1)["state"], "unknown")
        self.assertEqual(self.backlog_summary(first + frame(3, 12, uptime_ms=900152))["state"], "unknown")
        self.assertEqual(self.backlog_summary(frame(1, 10, 2) + frame(2, 10, 1) + frame(3, 10, 2), expected=1)["state"], "unknown")
        self.assertEqual(self.backlog_summary(first + frame(3, 12, REPORT.MAX_U64))["state"], "unknown")

    def test_review_backlog_unavailable_and_partial(self):
        data = b"".join(periodic_batch(i) for i in range(1, 4))
        legacy = self.backlog_summary(data)
        self.assertFalse(legacy["available"])
        for key in ("state", "peak_pending", "completed", "completed_per_second", "stalled_episodes", "longest_episode"):
            self.assertIsNone(legacy[key])
        self.assertIn(b"DNS refresh backlog: N/A", self.run_tool(data, extra=("--review",), format="text").stdout)
        data = self.backlog_frame(1, 3) + periodic_batch(2) + self.backlog_frame(3, 3)
        summary = self.backlog_summary(data)
        self.assertTrue(summary["available"])
        self.assertEqual(summary["state"], "unknown")
        self.assertIsNone(summary["completed"])
        self.assertIsNone(summary["completed_per_second"])

    def test_review_transient_wait_is_separate_from_backlog(self):
        old = b"".join(self.backlog_frame(i, 0) for i in (1, 2, 3))
        data = b"".join(self.backlog_frame(i, 0, transient=i) for i in (1, 2, 3))
        data += self.backlog_frame(4, 0, transient=0, reason="shutdown")
        legacy = self.backlog_summary(old)
        self.assertIsNone(legacy["transient"])
        summary = self.backlog_summary(data)
        self.assertEqual((summary["state"], summary["last_seq"], summary["backoff"], summary["transient"]), ("clear", 3, 0, 3))
        self.assertEqual(summary["latest_window"], legacy["latest_window"])
        for log, value, cell in ((old, b"N/A", ""), (data, b"3", "3")):
            self.assertIn(b"backoff=0 transient=" + value, self.run_tool(log, extra=("--review",), format="text").stdout)
            row, = csv.DictReader(io.StringIO(self.run_tool(log, extra=("--review",), format="csv").stdout.decode()))
            self.assertEqual(row["backlog_transient"], cell)

    def test_compare_transient_waits_with_legacy_reviews(self):
        left, right = self.root / "before.json", self.root / "after.json"
        review = self.run_tool(self.backlog_frame(1, 0, transient=0), extra=("--review",))
        backlog = review["instances"][0]["backlog"]
        self.assertEqual(backlog.pop("transient"), 0)
        left.write_text(json.dumps(review))
        backlog["transient"] = 2
        right.write_text(json.dumps(review))

        def compare(paths):
            rows = self.run_tool(paths=paths, extra=("--compare",))["metrics"]
            row, = (row for row in rows if row["metric"] == "backlog_transient")
            return tuple(row[k] for k in ("before", "after", "delta", "change_pct"))

        self.assertEqual(compare([left, right]), (None, 2, None, None))
        self.assertEqual(compare([right, left]), (2, None, None, None))
        for value in (None, 0, 4):
            backlog["transient"] = value
            left.write_text(json.dumps(review))
            self.assertEqual(compare([left, right]), (value, 2, None if value is None else 2 - value, -50 if value else None))
        for value in (False, -1, 1.5, "1", REPORT.MAX_U64 + 1):
            backlog["transient"] = value
            left.write_text(json.dumps(review))
            self.assertFalse(self.run_tool(paths=[left, right], extra=("--compare",), expected=2).stdout)

    def test_compare_review_windows(self):
        opts = ("--review", "--cadence", "900")
        before, after = self.root / "before.json", self.root / "after.json"
        for path, seq, increase in ((before, 2, 10), (after, 3, 40)):
            frames = [periodic_batch(n) for n in range(1, seq + 1)]
            frames[-1] = replace_fields(frames[-1], b" family=listener ", accepted_total=increase)
            report = self.run_tool(b"".join(frames), extra=opts)
            path.write_text(json.dumps(report))
        files = [before, after]
        report = self.run_tool(paths=files, extra=("--compare",))
        rows = {row["metric"]: row for row in report["metrics"]}
        self.assertEqual((rows["span_seconds"]["before"], rows["span_seconds"]["after"]), (900, 1800))
        self.assertEqual((rows["accepted_per_hour"]["before"], rows["accepted_per_hour"]["after"]), (40, 80))
        self.assertEqual((rows["accepted_per_hour"]["delta"], rows["accepted_per_hour"]["change_pct"]), (40, 100))
        self.assertEqual(rows["delivery"]["before"], "INCOMPLETE")
        self.assertIsNone(rows["refresh_completed_total"]["before"])
        self.assertEqual(rows["missed_intervals"]["before"], 0)
        self.assertIsNone(rows["missed_intervals"]["change_pct"])
        self.assertIsNone(rows["delivery"]["delta"])
        text = self.run_tool(paths=files, extra=("--compare",), format="text")
        self.assertIn(b"helper_limit", text.stdout)
        exported = self.run_tool(paths=files, extra=("--compare",), format="csv")
        table = csv.DictReader(io.StringIO(exported.stdout.decode()))
        self.assertEqual(table.fieldnames, ["metric", "before", "after", "delta", "change_pct"])
        self.assertEqual(len(list(table)), len(rows))

    def test_compare_samples_and_missing_values(self):
        def connect(frame, ok, samples, total):
            return extend_row(frame, b" family=route ", b" request_mode=short ", connect_ipv4_ok=ok, connect_ipv4_samples=samples, connect_ipv4_sum_us=total)
        data = connect(periodic_batch(1), 0, 0, 0) + connect(periodic_batch(2), 2, 2, 5000) + connect(periodic_batch(3), 10, 10, 40000)
        report = self.run_tool(data, extra=("--review",))
        values = REPORT.comparison_values(report)
        self.assertEqual(values["route/short.connect_ipv4_mean_ms"], 4)
        self.assertEqual(values["helper_limit"], 2)
        self.assertGreater(values["absent_counters"], 0)
        values = REPORT.comparison_values(self.run_tool(BATCHES[2], extra=("--review",)))
        self.assertIsNone(values["short_per_hour"])
        self.assertIsNone(values["route/short.connect_ipv4_mean_ms"])

    def test_compare_rejects_incompatible_inputs(self):
        multiple = self.run_tool(extra=("--review",))
        single = self.run_tool(BATCHES[2], extra=("--review",))
        left, right = self.root / "left", self.root / "right"
        left.write_text(json.dumps(single))
        for other in (multiple, dict(single, mode="sessions"), dict(single, review_schema=2), dict(single, instances=[{}]), None):
            right.write_text(json.dumps(other))
            result = self.run_tool(paths=[left, right], extra=("--compare",), expected=2)
            self.assertFalse(result.stdout)
        single["instances"][0]["histograms"]["attempt_ms/a"]["mean"] = 42
        right.write_text(json.dumps(single))
        self.run_tool(paths=[left, right], extra=("--compare",), expected=2)
        right.write_text("{")
        self.run_tool(paths=[left, right], extra=("--compare",), expected=2)
        self.run_tool(paths=[left], extra=("--compare",), expected=2)
        for opts in (("--max-sessions", "5"), ("--review", "--max-sessions", "2"), ("--sessions", "--max-instances", "1")):
            self.run_tool(extra=opts, expected=2)
        for opts in (("--review",), ("--sessions",), ("--intervals",), ("--cadence", "900"), ("--instance", "102-2000-0"), ("--since", "2020-01-01T00:00:00Z"),
                     ("--log-name", "x"), ("--max-instances", "1"), ("--max-sessions", "1")):
            self.run_tool(paths=[left, left], extra=("--compare",) + opts, expected=2)

    def test_connect_latency_buckets(self):
        def frame(batch, samples, buckets):
            batch = extend_row(batch, b" family=route ", b" request_mode=short ", connect_ipv4_ok=samples, connect_ipv4_samples=samples, connect_ipv4_sum_us=samples * 1000,
                               connect_ipv6_samples=samples)
            batch = extend_row(batch, b" family=route ", b" request_mode=worker ", connect_ipv4_samples=samples)
            return extend_row(batch, b" name=route_ms request_mode=short ", connect_ipv4_le_10=buckets[0], connect_ipv4_le_250=buckets[1])

        first = frame(BATCHES[2], 5, (1, 4))
        key = "histogram/route_ms/short.connect_ipv4_le_250"
        self.assertEqual(self.run_tool(data=first + frame(BATCHES[3], 8, (2, 6)))["aggregate_counter_deltas"][key], 2)
        invalid = self.run_tool(data=first + frame(BATCHES[3], 7, (4, 3)), expected=1)
        self.assertEqual(invalid["errors"]["invariant_violation"], 1)
        for samples, buckets in ((8, (4, 5)), (6, (1, 6))):
            with self.subTest(samples=samples, buckets=buckets):
                data = first + frame(BATCHES[3], samples, buckets)
                invalid = self.run_tool(data=data, expected=1)
                self.assertEqual(invalid["errors"]["invalid_connect_bucket_delta"], 1)
                for deltas in (invalid["instances"][0]["counter_deltas"], invalid["aggregate_counter_deltas"]):
                    for field in (key, "histogram/route_ms/short.connect_ipv4_le_10", "route/short.connect_ipv4_samples", "route/short.connect_ipv4_sum_us"):
                        self.assertIsNone(deltas[field], field)
                    for field in ("route/short.connect_ipv4_ok", "route/short.connect_ipv6_samples", "route/worker.connect_ipv4_samples"):
                        self.assertEqual(deltas[field], samples - 5, field)
                csv_row, = csv.DictReader(io.StringIO(self.run_tool(data=data, format="csv", expected=1).stdout.decode()))
                self.assertEqual((csv_row["route_short_connect_ipv4_samples"], csv_row["route_short_connect_ipv4_sum_us"]), ("", ""))

    def test_relay_sample_counts(self):
        for mode in (b"short", b"worker"):
            row = (b" family=route ", b" request_mode=" + mode + b" ")
            outcomes = dict(relay_closed=1, relay_idle=1, relay_error=1, relay_interrupted=0)
            for samples in (0, 2, 3):
                self.assertTrue(self.run_tool(extend_row(BATCHES[2], *row, **outcomes, relay_samples=samples))["ok"])
            rejected = self.run_tool(extend_row(BATCHES[2], *row, **outcomes, relay_samples=4), expected=1)
            self.assertEqual(rejected["counts"]["rejected_snapshots"], 1)
            self.assertIn("relay_samples_" + mode.decode(), [issue["detail"] for issue in rejected["issue_examples"]])
            self.assertTrue(self.run_tool(extend_row(BATCHES[2], *row, relay_closed=0, relay_samples=4))["ok"])
            saturated = self.run_tool(extend_row(BATCHES[2], *row, **outcomes, relay_samples=REPORT.MAX_U64))
            self.assertEqual(saturated["warnings"]["counter_saturated"], 1)

    def test_dns_refresh_extensions(self):
        background = b" priority=background qtype=srv started="
        interactive = b" priority=interactive qtype=srv started="

        def frame(index, count, pending):
            batch = extend_row(BATCHES[index], b" scope=supervisor ", interests_refresh_current=1, refresh_entries_current=5, refresh_pending_current=pending,
                               refresh_backoff_current=1, refresh_completed_total=count, refresh_failed_total=0)
            for selector in (background, interactive):
                batch = replace_fields(batch, selector, started=count + 2, coalesced=count + 1)
                jobs = count if selector == background else 0
                batch = extend_row(batch, selector, refresh_started=jobs, refresh_coalesced=jobs, refresh_joined=count - jobs)
            return batch

        first, last = frame(2, 3, 3), frame(3, 5, 0)
        data = first + last
        result = self.run_tool(data)
        instance, = result["instances"]
        gauge = "capacity/supervisor.refresh_pending_current"
        self.assertEqual((instance["current"][gauge], instance["sampled_gauge_peaks"][gauge]), (0, 3))
        self.assertNotIn(gauge, instance["counter_deltas"])
        for key in ("capacity/supervisor.refresh_completed_total", "schedule/background/srv.refresh_started", "schedule/background/srv.refresh_coalesced", "schedule/interactive/srv.refresh_joined"):
            self.assertEqual(result["aggregate_counter_deltas"][key], 2)
        text = self.run_tool(data, format="text").stdout
        self.assertIn(b"interactive srv DNS refresh schedule: refresh_joined=2", text)
        row, = csv.DictReader(io.StringIO(self.run_tool(data, format="csv").stdout.decode()))
        self.assertEqual((row["capacity_supervisor_refresh_pending_current"], row["schedule_background_srv_refresh_started"]), ("0", "2"))
        legacy = re.sub(rb" (?:interests_refresh_current|refresh_[a-z_]+)=\d+", b"", last)
        for mixed in (BATCHES[2] + last, first + legacy, BATCHES[0] + data):
            result = self.run_tool(mixed)
            self.assertIsNone(result["aggregate_counter_deltas"]["schedule/background/srv.refresh_started"])
            self.assertNotIn(gauge, result["aggregate_counter_deltas"])
        for selector, key in ((background, "refresh_started"), (background, "refresh_coalesced"), (interactive, "refresh_joined")):
            invalid = replace_fields(last, selector, **{key: 8})
            self.assertEqual(self.run_tool(invalid, expected=1)["errors"]["invariant_violation"], 1)
            invalid = replace_fields(last, selector, **{key: 6})
            self.assertEqual(self.run_tool(first + invalid, expected=1)["errors"]["invalid_refresh_delta"], 1)
        for selector, key in ((background, "refresh_joined"), (interactive, "refresh_started"), (interactive, "refresh_coalesced"), (b" scope=supervisor ", "refresh_entries_current")):
            self.assertEqual(self.run_tool(replace_fields(last, selector, **{key: 1}), expected=1)["errors"]["invariant_violation"], 1)

    def test_transient_gauge_with_mixed_rotations(self):
        old = self.backlog_frame(1, 0)
        new = self.backlog_frame(2, 0, transient=3) + self.backlog_frame(3, 0, transient=0)
        paths = [self.root / "access.log.1.gz", self.root / "access.log"]
        paths[0].write_bytes(gzip.compress(old))
        paths[1].write_bytes(new)
        result = self.run_tool(paths=paths, extra=("--intervals",))
        label = "capacity/supervisor.refresh_transient_current"
        item, = result["instances"]
        self.assertEqual((item["current"][label], item["sampled_gauge_peaks"][label]), (0, 3))
        self.assertNotIn(label, item["counter_deltas"])
        self.assertNotIn(label, result["aggregate_counter_deltas"])
        first, second = result["intervals"]
        self.assertIsNone(first["gauge_changes"][label])
        self.assertEqual(second["gauge_changes"][label], -3)
        self.assertIn(b"transient=0", self.run_tool(paths=paths, extra=("--intervals",), format="text").stdout)
        for log, value, cell in ((old, b"N/A", ""), (new, b"0", "0")):
            self.assertIn(b"refresh_transient_current=" + value, self.run_tool(log, format="text").stdout)
            row, = csv.DictReader(io.StringIO(self.run_tool(log, format="csv").stdout.decode()))
            self.assertEqual(row["capacity_supervisor_refresh_transient_current"], cell)

    def test_transient_ownership_and_wire_order(self):
        selector = b" scope=supervisor "
        for transient, total in ((None, 4), (2, 6)):
            valid = replace_fields(self.backlog_frame(1, 2, backoff=1, transient=transient), selector, refresh_entries_current=total)
            self.run_tool(valid)
            invalid = replace_fields(valid, selector, refresh_entries_current=total - 1)
            self.assertEqual(self.run_tool(invalid, expected=1)["errors"]["invariant_violation"], 1)
        frame = self.backlog_frame(1, 0, transient=1)
        reordered = frame.replace(b"refresh_failed_total=0 refresh_transient_current=1", b"refresh_transient_current=1 refresh_failed_total=0")
        for invalid, issue in ((reordered, "invalid_optional_order"), (extend_row(frame, selector, refresh_transient_current=2), "duplicate_keys"),
                               (replace_fields(frame, selector, refresh_transient_current=REPORT.MAX_U64 + 1), "invalid_numeric_or_reason")):
            self.assertEqual(self.run_tool(invalid, expected=1)["errors"][issue], 1)

    def test_multiple_address_results(self):
        for mode in ("short", "worker"):
            def batch(index, attempts, wins):
                return extend_row(BATCHES[index], b" family=route ", b" request_mode=" + mode.encode() + b" ", connect_ipv6_cancelled=wins, dial_multiple=attempts, dial_fallback_ok=wins, dial_budget_limited=1)

            fields = self.run_tool(batch(2, 0, 0) + batch(3, 3, 2))["instances"][0]["counter_deltas"]
            self.assertEqual([fields["route/" + mode + "." + k] for k in REPORT.DIAL_FIELDS], [3, 2, 0])
            self.assertEqual(self.run_tool(batch(2, 1, 2), expected=1)["counts"]["rejected_snapshots"], 1)
            self.assertIsNone(self.run_tool(BATCHES[2] + batch(3, 2, 1))["aggregate_counter_deltas"]["route/" + mode + ".dial_multiple"])

    def test_srv_failover_subsets_and_intervals(self):
        for mode in ("short", "worker"):
            def frame(seq, multiple, fallback, started, ok):
                row = b" request_mode=" + mode.encode() + b" "
                data = extend_row(periodic_batch(seq), b" family=route ", row, dial_multiple=multiple, dial_fallback_ok=fallback)
                return extend_row(data, b" name=route_ms" + row, srv_failover_started=started, srv_failover_ok=ok, srv_failover_unavailable=seq, srv_failover_limited=0)

            prefix = "histogram/route_ms/" + mode + "."
            first = frame(2, 5, 3, 3, 1)
            valid = frame(3, 8, 5, 4, 2)
            data = first + valid
            result = self.run_tool(data, extra=("--intervals",))
            for delta in (result["aggregate_counter_deltas"], result["intervals"][0]["counter_deltas"]):
                self.assertEqual([delta[prefix + key] for key in REPORT.FAILOVER_FIELDS], [1, 1, 1, 0])
            self.assertIn(b"srv_failover_ok=1", self.run_tool(data, format="text", extra=("--intervals",)).stdout)
            row, = csv.DictReader(io.StringIO(self.run_tool(data, format="csv").stdout.decode()))
            self.assertEqual(row["histogram_route_ms_" + mode + "_srv_failover_started"], "1")
            self.assertIsNone(self.run_tool(periodic_batch(2) + valid)["aggregate_counter_deltas"][prefix + "srv_failover_ok"])
            for values in ((2, 2, 3, 0), (3, 2, 1, 2), (3, 1, 2, 2)):
                self.assertEqual(self.run_tool(frame(2, *values), expected=1)["counts"]["rejected_snapshots"], 1)
            for values, field in (((6, 5, 4, 2), "dial_fallback_ok"), ((6, 4, 5, 2), "srv_failover_started"),
                                  ((8, 5, 4, 3), "srv_failover_ok"), ((8, 4, 5, 3), "srv_failover_ok")):
                bad = first + frame(3, *values) + frame(4, *(v + 1 for v in values))
                report = self.run_tool(bad, extra=("--intervals",), expected=1)
                self.assertEqual(report["errors"], {"invalid_dial_delta": 1})
                key = (prefix if field.startswith("srv_") else "route/" + mode + ".") + field
                self.assertEqual([i["counter_deltas"][key] for i in report["intervals"]], [None, 1])
                self.assertIsNone(report["aggregate_counter_deltas"][key])
            saturated = self.run_tool(first + frame(3, 6, REPORT.MAX_U64, 4, 2))
            self.assertEqual(saturated["warnings"], {"counter_saturated": 1})
            reset = self.run_tool(first + frame(3, 6, 2, 4, 2), expected=1)
            self.assertEqual(reset["errors"], {"counter_decreased": 1})

    def test_connection_result_extensions(self):
        def append(batch, extension):
            return re.sub(rb"( family=route [^\n]* request_mode=short [^\n]*)", lambda m: m[0] + b" " + extension, batch)

        first = append(BATCHES[2], b"connect_ipv4_ok=3 connect_ipv4_samples=3 relay_to_client_bytes=42")
        last = append(BATCHES[3], b"connect_ipv4_ok=5 ignored_future=value connect_ipv4_samples=5 relay_to_client_bytes=76")
        report = self.run_tool(data=first + last)
        fields = report["instances"][0]["counter_deltas"]
        key = "route/short.connect_ipv4_ok"
        self.assertEqual((fields[key], fields["route/short.relay_to_client_bytes"]), (2, 34))
        self.assertIsNone(fields["route/worker.connect_ipv4_ok"])
        self.assertEqual(report["aggregate_counter_deltas"][key], 2)
        text = self.run_tool(data=first + last, format="text").stdout
        self.assertIn(b"short connection results", text)
        self.assertIn(b"connect_ipv4_ok=2", text)
        row, = csv.DictReader(io.StringIO(self.run_tool(data=first + last, format="csv").stdout.decode()))
        self.assertEqual((row["route_short_connect_ipv4_ok"], row["route_worker_connect_ipv4_ok"]), ("2", ""))
        for inputs in (BATCHES[2] + last, first + BATCHES[3], BATCHES[0] + first + last):
            with self.subTest(inputs=len(inputs)):
                self.assertIsNone(self.run_tool(data=inputs)["aggregate_counter_deltas"][key])
        for extension, issue in ((b"connect_ipv4_samples=1 connect_ipv4_ok=1", "invalid_optional_order"),
                                 (b"connect_ipv4_ok=no", "invalid_numeric_or_reason")):
            with self.subTest(extension=extension):
                self.assertEqual(self.run_tool(data=first + append(BATCHES[3], extension), expected=1)["errors"][issue], 1)

    def test_text_distinguishes_absent_unknown_and_zero_worker_reports(self):
        def frame(batch, value):
            return extend_row(batch, b" family=listener ", worker_reports_received_total=value, worker_reports_missing_total=value,
                              worker_reports_invalid_total=value, worker_reports_unfinished_total=value)

        heading = b"102-2000-0 worker reports: "
        self.assertNotIn(heading, self.run_tool(BATCHES[2] + BATCHES[3], format="text").stdout)
        text = self.run_tool(BATCHES[0] + frame(BATCHES[2], REPORT.MAX_U64) + frame(BATCHES[3], REPORT.MAX_U64), format="text").stdout
        self.assertNotIn(b"101-1000-0 worker reports:", text)
        self.assertIn(heading + b"unknown\n", text)
        self.assertIn(b"counter_saturated", text)
        text = self.run_tool(frame(BATCHES[2], 1) + frame(BATCHES[3], 0), format="text", expected=1).stdout
        self.assertIn(heading + b"unknown\n", text)
        middle_only = BATCHES[2] + frame(BATCHES[3], 0) + BATCHES[3].replace(b" seq=2 ", b" seq=3 ")
        self.assertIn(heading + b"unknown\n", self.run_tool(middle_only, format="text").stdout)
        self.assertIn(heading + b"no change\n", self.run_tool(frame(BATCHES[2], 0) + frame(BATCHES[3], 0), format="text").stdout)

    def test_baseline_deltas_and_high_water(self):
        report = self.run_tool()
        self.assertEqual(report["counts"]["complete_snapshots"], 4)
        self.assertEqual(report["counts"]["valid_metrics_lines"], 192)
        self.assertEqual(report["helper_events"], {"degraded": 2})
        self.assertEqual(report["helper_failure_events"], {"exit": 2})
        self.assertEqual(len(report["instances"]), 2)
        old = report["instances"][0]
        self.assertEqual(old["first"]["seq"], 67)
        self.assertEqual(old["counter_deltas"]["listener.accepted_total"], 0)
        self.assertEqual(old["counter_deltas"]["helper.spawn_success"], 2)
        self.assertEqual(old["lifetime_peaks"]["listener.connections_high_water"], 1)
        self.assertNotIn("listener.connections_high_water", report["aggregate_counter_deltas"])
        self.assertTrue(all(item["version"] is None for item in report["instances"]))

    def test_capacity_changes(self):
        for label, value in LIMITS.items():
            with self.subTest(field=label):
                row, key = label.split(".")
                family, _, scope = row.partition("/")
                selector = (" family=" + family + " ").encode("ascii") if not scope else (" scope=" + scope + " ").encode("ascii")
                last = replace_fields(BATCHES[1], selector, **{key: value + 1})
                report = self.run_tool(BATCHES[0] + last, expected=1)
                self.assertEqual(report["errors"], {"limit_changed": 1})
                self.assertEqual(report["issue_examples"][0]["detail"], label)
                self.assertEqual(report["instances"][0]["limits"][label], value + 1)
                self.assertNotIn(label, report["aggregate_counter_deltas"])

    def test_counter_decrease_is_unknown_not_negative(self):
        first = replace_fields(BATCHES[0], b" family=meta ", missed_intervals=1)
        report = self.run_tool(first + BATCHES[1], expected=1)
        self.assertEqual(report["errors"]["counter_decreased"], 1)
        self.assertIsNone(report["aggregate_counter_deltas"]["meta.missed_intervals"])

    def test_custom_directory_basename(self):
        (self.root / "relay").write_bytes(BATCHES[1])
        (self.root / "relay.1.gz").write_bytes(gzip.compress(BATCHES[0], mtime=0))
        report = self.run_tool(paths=[self.root], extra=("--log-name", "relay"))
        self.assertEqual(report["counts"]["complete_snapshots"], 2)
        self.assertEqual(report["instances"][0]["first"]["seq"], 67)

    def test_directory_and_natural_rotation_order(self):
        parts = [DATA[:DATA.index(METRICS[40])], b"".join(METRICS[40:95]), b"".join(METRICS[95:150]), b"".join(METRICS[150:])]
        (self.root / "access.log.14.gz").write_bytes(gzip.compress(parts[0], mtime=0))
        (self.root / "access.log.2.gz").write_bytes(gzip.compress(parts[1], mtime=0))
        (self.root / "access.log.1").write_bytes(parts[2])
        (self.root / "access.log").write_bytes(parts[3])
        # Helper records omitted by the excerpt splitting above are irrelevant
        # to snapshot assembly. Missing rotation number 13 is not a data gap.
        report = self.run_tool(paths=[self.root])
        self.assertEqual(report["counts"]["complete_snapshots"], 4)
        explicit = self.run_tool(paths=sorted(self.root.glob("access.log*")))
        self.assertEqual(explicit["aggregate_counter_deltas"], report["aggregate_counter_deltas"])

    def test_duplicate_key_and_misplaced_extension(self):
        for replacement, error in ((b" format_drops=0 extra=1 extra=2\n", "duplicate_keys"),
                                   (b" extra=1 format_drops=0\n", "invalid_baseline_order")):
            with self.subTest(error=error):
                data = BATCHES[0].replace(b" format_drops=0\n", replacement)
                report = self.run_tool(data, expected=1)
                self.assertIn(error, report["errors"])
                self.assertEqual(report["counts"].get("complete_snapshots", 0), 0)

    def test_duplicate_row_invalidates_the_batch(self):
        first = BATCHES[0].splitlines(keepends=True)
        report = self.run_tool(b"".join(first + [first[10]]) + BATCHES[1], expected=1)
        self.assertEqual(report["errors"]["duplicate_row"], 1)
        self.assertEqual(report["counts"]["complete_snapshots"], 1)

    def test_empty_timestamp_is_accepted(self):
        data = re.sub(rb"^\[[^\]]+\]", b"[]", BATCHES[0], flags=re.M)
        report = self.run_tool(data)
        self.assertIsNone(report["instances"][0]["first"]["time"])

    def test_file_and_gzip_stdin(self):
        for data in (DATA, gzip.compress(DATA, mtime=0)):
            with self.subTest(compressed=data[:2] == b"\x1f\x8b"):
                report = self.run_tool(paths=["-"], stdin=data)
                self.assertEqual(report["counts"]["complete_snapshots"], 4)

    def test_fixture_anonymization(self):
        self.assertNotIn(b"2026-", DATA)
        self.assertNotIn(b"username:", DATA)
        self.assertNotIn(b"/home/", DATA)
        self.assertEqual(set(re.findall(rb"\binstance=([^ ]+)", DATA)), {b"101-1000-0", b"102-2000-0"})
        self.assertEqual(set(re.findall(rb"\bpid=([0-9]+)", DATA)), {b"101", b"102", b"201", b"202"})

    def test_forged_prefix_inside_access_record_is_ignored(self):
        forged = (b"[2020-01-01 00:00:00 UTC+08:00] [INFO] src: 192.0.2.20, vhost: fake\\r\\n" + METRICS[0])
        report = self.run_tool(forged + DATA)
        self.assertEqual(report["counts"]["complete_snapshots"], 4)
        self.assertGreater(report["counts"]["ignored_lines"], 3)

    def test_histogram_units_and_bucket_bounds(self):
        first, last = BATCHES[:2]
        for name, total, bucket in (("attempt_ms", 6000, 5), ("ttl_seconds", 120, 60), ("assembly_bytes", 64, 64)):
            if name == "ttl_seconds":
                # TTL adds payload_kind to its selector.
                selector = b" name=ttl_seconds qtype=a payload_kind=positive "
                def set_ttl(batch, count, value):
                    fields = {key: count if key in ("count", "le_inf") or (key.startswith("le_") and int(key[3:]) >= 60) else 0
                              for key in ("le_0", "le_1", "le_5", "le_30", "le_60", "le_300", "le_1800", "le_3600", "le_21600", "le_86400", "le_604800", "le_2592000", "le_inf", "count")}
                    return replace_fields(batch, selector, sum_seconds=value, **fields)
                first, last = set_ttl(first, 0, 0), set_ttl(last, 2, total)
            else:
                first, last = histogram(first, name, 0, 0, bucket), histogram(last, name, 2, total, bucket)
        report = self.run_tool(first + last)
        hist = report["instances"][0]["histograms"]
        self.assertEqual(hist["attempt_ms/a"]["mean"], 3)
        self.assertEqual(hist["attempt_ms/a"]["percentile_upper_bounds"]["p95"], 5)
        self.assertEqual(hist["ttl_seconds/a/positive"]["mean"], 60)
        self.assertEqual(hist["assembly_bytes/a"]["mean"], 32)

    def test_invalid_helper_grammar(self):
        line = next(line for line in DATA.splitlines(keepends=True) if b"resolver_helper " in line)
        for modified in (line[:-1] + b" extra=1\n", line.replace(b"failure=exit", b"failure=unknown"),
                         line.replace(b" suppressed=0", b""), line.replace(b"slot=0 pid=201", b"pid=201 slot=0")):
            with self.subTest(line=modified):
                report = self.run_tool(DATA.replace(line, modified, 1), expected=1)
                self.assertEqual(report["errors"]["invalid_helper_event"], 1)

    def test_invalid_histogram_interval(self):
        first = histogram(BATCHES[0], "attempt_ms", 2, 6000, 5)
        last = histogram(BATCHES[1], "attempt_ms", 3, 7000, 5)
        last = replace_fields(last, b" name=attempt_ms qtype=a ", le_1=2)
        report = self.run_tool(first + last, expected=1)
        self.assertIn("invalid_histogram_delta", report["errors"])
        self.assertIsNone(report["instances"][0]["histograms"]["attempt_ms/a"]["count"])

    def test_invalid_timestamp_and_truncated_glued_line(self):
        bad_time = BATCHES[0].replace(b"[2020-01-01", b"[2020-99-99", 1)
        report = self.run_tool(bad_time, expected=1)
        self.assertIn("invalid_prefix_or_encoding", report["errors"])
        lines = BATCHES[0].splitlines(keepends=True)
        glued = lines[0][:-10] + lines[1] + b"".join(lines[2:])
        report = self.run_tool(glued, expected=1)
        self.assertIn("invalid_tokens", report["errors"])
        self.assertEqual(report["counts"].get("complete_snapshots", 0), 0)

    def test_limit_counter_decreases_are_unknown(self):
        first, labels = limit_counters(BATCHES[0], 29)
        last, _ = limit_counters(BATCHES[1], 11)
        report = self.run_tool(first + last, expected=1)
        self.assertEqual(set(report["errors"]), {"counter_decreased"})
        self.assertEqual(report["instances"][0]["limits"], LIMITS)
        for label in labels:
            with self.subTest(field=label):
                self.assertIsNone(report["instances"][0]["counter_deltas"][label])
                self.assertIsNone(report["aggregate_counter_deltas"][label])

    def test_limit_counter_saturation_is_not_a_capacity_change(self):
        first, labels = limit_counters(BATCHES[0], (1 << 64) - 2)
        last, _ = limit_counters(BATCHES[1], (1 << 64) - 1)
        report = self.run_tool(first + last)
        self.assertEqual(report["errors"], {})
        self.assertIn("counter_saturated", report["warnings"])
        self.assertEqual(report["instances"][0]["limits"], LIMITS)
        for label in labels:
            with self.subTest(field=label):
                self.assertIsNone(report["instances"][0]["counter_deltas"][label])
                self.assertIsNone(report["aggregate_counter_deltas"][label])

    def test_limit_counters_increase_without_capacity_changes(self):
        first, labels = limit_counters(BATCHES[0], 11)
        last, _ = limit_counters(BATCHES[1], 29)
        report = self.run_tool(first + last)
        self.assertTrue(report["ok"])
        self.assertEqual(report["errors"], {})
        self.assertEqual(report["counts"]["complete_snapshots"], 2)
        self.assertEqual(report["instances"][0]["limits"], LIMITS)
        self.assertEqual(len(labels), 34)
        for label in labels:
            with self.subTest(field=label):
                self.assertEqual(report["instances"][0]["counter_deltas"][label], 18)
                self.assertEqual(report["aggregate_counter_deltas"][label], 18)

    def test_missing_row_and_missing_baseline_key(self):
        lines = BATCHES[0].splitlines(keepends=True)
        report = self.run_tool(b"".join(lines[:10] + lines[11:]) + BATCHES[1], expected=1)
        self.assertEqual(report["errors"]["incomplete_snapshot"], 1)
        self.assertEqual(report["counts"]["complete_snapshots"], 1)
        report = self.run_tool(BATCHES[0].replace(b" format_drops=0", b"", 1), expected=1)
        self.assertIn("invalid_baseline_order", report["errors"])

    def test_numeric_overflow_and_crlf(self):
        report = self.run_tool(replace_fields(BATCHES[0], b" family=meta ", missed_intervals=1 << 64), expected=1)
        self.assertIn("invalid_numeric_or_reason", report["errors"])
        report = self.run_tool(BATCHES[0].replace(b"\n", b"\r\n"), expected=1)
        self.assertIn("invalid_physical_record", report["errors"])

    def test_optional_extensions_and_other_schema(self):
        report = self.run_tool(BATCHES[0].replace(b" format_drops=0\n", b" format_drops=0 future_value=ok\n"))
        self.assertEqual(report["counts"]["complete_snapshots"], 1)
        report = self.run_tool(BATCHES[0].replace(b"schema=1", b"schema=2") + BATCHES[1], expected=1)
        self.assertEqual(report["errors"]["unsupported_schema"], 48)
        self.assertEqual(report["counts"]["complete_snapshots"], 1)

    def test_output_formats_and_read_only_inputs(self):
        paths = [FIXTURES / "rotation-1.log", FIXTURES / "rotation-2.log"]
        before = [path.read_bytes() for path in paths]
        text = self.run_tool(paths=paths, format="text").stdout.decode()
        self.assertIn("4 complete", text)
        self.assertIn("version=unknown", text)
        metrics_bytes = sum(map(len, BATCHES))
        self.assertIn("Metrics log volume: {} of {} uncompressed input bytes ({:.2f}%)".format(metrics_bytes, len(DATA), 100 * metrics_bytes / len(DATA)), text)
        first_bytes = len(BATCHES[0]) + len(BATCHES[1])
        self.assertIn("Complete snapshots: {} bytes total, {:.2f} bytes per snapshot".format(first_bytes, first_bytes / 2), text)
        self.assertIn("Periodic spacing: unavailable", text)
        self.assertIn("Periodic spacing: 900000 to 900000 ms", text)
        result = self.run_tool(paths=paths, format="csv")
        rows = list(csv.DictReader(io.StringIO(result.stdout.decode())))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["accepted_delta"], "0")
        self.assertEqual(int(rows[0]["complete_snapshot_bytes"]), first_bytes)
        self.assertEqual(float(rows[0]["mean_snapshot_bytes"]), first_bytes / 2)
        self.assertEqual((rows[0]["periodic_spacing_min_ms"], rows[0]["periodic_spacing_max_ms"]), ("", ""))
        self.assertEqual((rows[1]["periodic_spacing_min_ms"], rows[1]["periodic_spacing_max_ms"]), ("900000", "900000"))
        self.assertEqual([path.read_bytes() for path in paths], before)

    def test_resource_and_input_failures(self):
        self.run_tool(paths=[self.root / "missing.log"], expected=2)
        self.run_tool(gzip.compress(DATA, mtime=0)[:-5], expected=2)
        self.run_tool(extra=("--max-instances", "1"), expected=2)
        self.run_tool(b"ordinary log\n", expected=1)

    def test_periodic_spacing_extrema_in_text(self):
        third = BATCHES[3].replace(b" seq=2 ", b" seq=3 ")
        third = replace_fields(third, b" family=meta ", uptime_ms=1800155)
        text = self.run_tool(BATCHES[2] + BATCHES[3] + third, format="text").stdout.decode()
        self.assertIn("Periodic spacing: 900000 to 900003 ms", text)

    def test_route_conservation(self):
        first = replace_fields(BATCHES[0], b" family=route instance=101-1000-0 request_mode=short ", requests_started=999)
        report = self.run_tool(first + BATCHES[1], expected=1)
        self.assertIn("invariant_violation", report["errors"])

    def test_rotation_split_plain_and_gzip(self):
        second = self.root / "second.bin"
        second.write_bytes(gzip.compress((FIXTURES / "rotation-2.log").read_bytes(), mtime=0))
        report = self.run_tool(paths=[FIXTURES / "rotation-1.log", second])
        self.assertEqual(report["counts"]["complete_snapshots"], 4)
        self.assertEqual(report["counts"]["input_bytes"], len(DATA))
        self.assertEqual(report["counts"]["metrics_bytes"], sum(map(len, BATCHES)))
        self.assertAlmostEqual(report["metrics_byte_percent"], 100 * sum(map(len, BATCHES)) / len(DATA))
        for item, expected in zip(report["instances"], [len(BATCHES[0]) + len(BATCHES[1]), len(BATCHES[2]) + len(BATCHES[3])]):
            self.assertEqual(item["complete_snapshot_bytes"], expected)
            self.assertEqual(item["mean_snapshot_bytes"], expected / 2)

    def test_saturation_is_not_an_exact_zero_delta(self):
        last = replace_fields(BATCHES[1], b" family=meta ", missed_intervals=(1 << 64) - 1)
        report = self.run_tool(BATCHES[0] + last)
        self.assertEqual(report["warnings"]["counter_saturated"], 1)
        self.assertIsNone(report["aggregate_counter_deltas"]["meta.missed_intervals"])

    def test_sequence_gap_and_reverse_order(self):
        last = BATCHES[1].replace(b" seq=68 ", b" seq=70 ")
        report = self.run_tool(BATCHES[0] + last, expected=1)
        self.assertEqual(report["instances"][0]["sequence_gaps"], 2)
        report = self.run_tool(BATCHES[1] + BATCHES[0], expected=1)
        self.assertIn("out_of_order_sequence", report["errors"])

    def test_stdin_preserves_input_order_between_rotations(self):
        first = self.root / "access.log.1"
        last = self.root / "access.log"
        first.write_bytes(BATCHES[0])
        last.write_bytes(BATCHES[2] + BATCHES[3])
        banner = b"[2020-01-01 08:45:18 UTC+08:00] [INFO] Starting mcrelay v1.3 on PID 102...\n"
        report = self.run_tool(paths=[first, "-", last], stdin=BATCHES[1] + banner)
        self.assertEqual(report["counts"]["complete_snapshots"], 4)
        self.assertEqual(report["instances"][1]["version"], "v1.3")

    def test_startup_versions_and_pid_reuse(self):
        prefix = b"[2020-01-01 08:40:00 UTC+08:00] [INFO] Starting mcrelay v1.2 on PID 101...\n"
        newer = (BATCHES[2] + BATCHES[3]).replace(b"instance=102-2000-0", b"instance=101-2000-0").replace(b" pid=102 ", b" pid=101 ")
        data = prefix + BATCHES[0] + BATCHES[1]
        report = self.run_tool(data + newer)
        self.assertEqual([item["version"] for item in report["instances"]], [None, None])
        banner = b"[2020-01-01 08:45:18 UTC+08:00] [INFO] Starting mcrelay v1.3-alpha+abc1234-debug(80) on PID 101...\n"
        report = self.run_tool(data + banner + newer)
        self.assertEqual([item["version"] for item in report["instances"]], [None, "v1.3-alpha+abc1234-debug(80)"])

    def test_unconsumed_banner_is_not_used_after_silent_pid_reuse(self):
        banner = b"[2020-01-01 08:00:00 UTC+08:00] [INFO] Starting mcrelay v-old on PID 101...\n"
        newer = BATCHES[2].replace(b"instance=102-2000-0", b"instance=101-2000-0").replace(b" pid=102 ", b" pid=101 ")
        newer = replace_fields(newer, b" family=meta ", reason="reconfigure", uptime_ms=60000)
        report = self.run_tool(banner + newer)
        self.assertIsNone(report["instances"][0]["version"])
        self.assertIsNone(report["instances"][0]["version_source"])

    def test_rejected_startup_snapshot_does_not_establish_version(self):
        banner = b"[2020-01-01 08:45:18 UTC+08:00] [INFO] Starting mcrelay v1.3 on PID 102...\n"
        incomplete = b"".join(BATCHES[2].splitlines(keepends=True)[:-1])
        report = self.run_tool(banner + incomplete + BATCHES[3], expected=1)
        self.assertEqual(report["counts"]["complete_snapshots"], 1)
        self.assertIsNone(report["instances"][0]["version"])

    def test_equals_in_startup_version(self):
        banner = b"[2020-01-01 08:45:18 UTC+08:00] [INFO] Starting mcrelay v1.3-alpha(build=42) on PID 102...\n"
        report = self.run_tool(banner + BATCHES[2])
        self.assertEqual(report["instances"][0]["version"], "v1.3-alpha(build=42)")

    def test_custom_basename_rotations_match_directory_and_explicit_inputs(self):
        current, older = self.root / "relay", self.root / "relay.1.gz"
        current.write_bytes(BATCHES[1])
        older.write_bytes(gzip.compress(BATCHES[0]))
        directory = self.run_tool(paths=[self.root], extra=["--log-name", "relay"])
        explicit = self.run_tool(paths=[current, older], extra=["--log-name", "relay"])
        self.assertEqual(directory["instances"], explicit["instances"])
        self.assertEqual(explicit["counts"]["complete_snapshots"], 2)

    def test_fragmented_plain_and_gzip_stdin(self):
        for payload in (DATA, gzip.compress(DATA)):
            with self.subTest(gzip=payload.startswith(b"\x1f\x8b")):
                with io.BufferedReader(FragmentedInput(payload)) as source:
                    report = REPORT.Report()
                    with mock.patch.object(REPORT.sys, "stdin", SimpleNamespace(buffer=source)):
                        REPORT.read_inputs(["-"], report)
                    self.assertFalse(source.closed)
                    result = report.result()
                    self.assertTrue(result["ok"], result["errors"])
                    self.assertEqual(result["counts"]["complete_snapshots"], 4)

    def test_detection_failure_closes_owned_file(self):
        source = io.BufferedReader(FailingInput())
        self.addCleanup(source.close)
        with mock.patch.object(REPORT, "open", return_value=source, create=True):
            with self.assertRaisesRegex(OSError, "injected detection failure"):
                REPORT.read_inputs(["unreadable.log"], REPORT.Report())
        self.assertTrue(source.closed)

    def test_gzip_failure_closes_file_and_preserves_stdin(self):
        for standard_input in (False, True):
            with self.subTest(stdin=standard_input):
                source = io.BufferedReader(io.BytesIO(gzip.compress(DATA)[:-8]))
                self.addCleanup(source.close)
                with mock.patch.object(REPORT, "open", return_value=source, create=True):
                    with mock.patch.object(REPORT.sys, "stdin", SimpleNamespace(buffer=source)):
                        with self.assertRaises(EOFError):
                            REPORT.read_inputs(["-" if standard_input else "broken.gz"], REPORT.Report())
                self.assertEqual(source.closed, not standard_input)

    def test_short_stdin_detection(self):
        for payload in (b"", b"\x1f", b"\n"):
            with self.subTest(payload=payload):
                report = self.run_tool(paths=["-"], stdin=payload, expected=1)
                self.assertEqual(report["errors"], {"no_complete_snapshots": 1})
        self.run_tool(paths=["-"], stdin=b"\x1f\x8b", expected=2)

    def test_traffic_excerpt_uses_window_deltas(self):
        report = self.run_tool(paths=[FIXTURES / "traffic.log"])
        item = report["instances"][0]
        self.assertEqual(report["counts"]["complete_snapshots"], 2)
        self.assertEqual(report["counts"]["ignored_lines"], 1)
        self.assertEqual(item["counter_deltas"]["listener.accepted_total"], 6)
        self.assertEqual(item["counter_deltas"]["listener.worker_spawn_total"], 1)
        self.assertIsNone(item["version"])
        self.assertNotIn("intervals", report)

    def test_intervals_pair_by_instance_across_rotations(self):
        banner = b"[2020-01-01 08:45:18 UTC+08:00] [INFO] Starting mcrelay v1.3 on PID 102...\n"
        # Interleave instances and split the last periodic batch across a compressed rotation.
        older, current = self.root / "access.log.1.gz", self.root / "access.log"
        cut = BATCHES[3].index(b"\n") + 1
        older.write_bytes(gzip.compress(BATCHES[0] + banner + BATCHES[2] + BATCHES[1] + BATCHES[3][:cut]))
        third = periodic_batch(3, reason="reconfigure", uptime_ms=900155)
        current.write_bytes(BATCHES[3][cut:] + third)
        report = self.run_tool(paths=[current, older], extra=("--intervals",))
        self.assertEqual(report["counts"]["intervals"], 3)
        old, new, reload = sorted(report["intervals"], key=lambda row: (row["instance"], row["first"]["seq"]))
        self.assertEqual((old["instance"], old["version"], old["last"]["reason"], old["span_seconds"]), ("101-1000-0", None, "shutdown", 250.495))
        self.assertEqual((new["instance"], new["version"], new["span_seconds"]), ("102-2000-0", "v1.3", 900))
        self.assertEqual(new["first"], {"seq": 1, "reason": "startup", "time": "2020-01-01T08:45:19+08:00"})
        self.assertEqual(new["last"], reload["first"])
        self.assertEqual((reload["last"]["seq"], reload["last"]["reason"], reload["span_seconds"]), (3, "reconfigure", 0.003))

    def test_intervals_capture_traffic(self):
        traffic = (FIXTURES / "traffic.log").read_bytes()
        row, = self.run_tool(traffic, extra=("--intervals",))["intervals"]
        self.assertEqual([row["counter_deltas"][k] for k in ("listener.accepted_total", "attempt/a.dispatched", "route/short.resolution_waited", "cache/a.expiry_positive")], [6, 1, 1, 1])
        timing = row["histograms"]["route_ms/short"]
        self.assertEqual((timing["count"], timing["percentile_upper_bounds"]["p95"]), (5, 50))
        self.assertAlmostEqual(timing["mean"], 9.1848)
        exported = self.run_tool(traffic, extra=("--intervals",), format="csv")
        line, = csv.DictReader(io.StringIO(exported.stdout.decode()))
        self.assertEqual((line["attempt_aaaa_dispatched"], line["route_short_resolution_waited"], line["route_ms_short_p95_upper"]), ("1", "1", "50"))

    def test_intervals_signed_cache_changes_and_optional_extensions(self):
        def frame(sequence, count, entries):
            batch = replace_fields(periodic_batch(sequence), b" scope=storage ", cache_entries_current=entries, cache_entries_high_water=5, cache_owned_bytes_current=entries * 2048)
            batch = extend_row(batch, b" scope=supervisor ", refresh_completed_total=count)
            return extend_row(batch, b" family=route ", b" request_mode=short ", connect_ipv4_ok=count)

        data = BATCHES[2] + frame(2, 5, 5) + frame(3, 7, 2)
        first, second = self.run_tool(data, extra=("--intervals",))["intervals"]
        for label in ("capacity/supervisor.refresh_completed_total", "route/short.connect_ipv4_ok"):
            self.assertIsNone(first["counter_deltas"][label])
            self.assertEqual(second["counter_deltas"][label], 2)
        self.assertEqual(second["current"]["capacity/storage.cache_entries_current"], 2)
        self.assertEqual(second["gauge_changes"]["capacity/storage.cache_owned_bytes_current"], -6144)
        rows = self.run_tool(paths=["-"], stdin=gzip.compress(data), format="csv", extra=("--intervals",))
        a, b = csv.DictReader(io.StringIO(rows.stdout.decode()))
        self.assertEqual((a["first_seq"], a["last_seq"], a["cache_entries_change"], a["capacity_supervisor_refresh_completed_total"]), ("1", "2", "3", ""))
        self.assertEqual((b["first_seq"], b["last_seq"], b["cache_entries_change"], b["capacity_supervisor_refresh_completed_total"]), ("2", "3", "-3", "2"))
        plain = self.run_tool(data, format="text", extra=("--intervals",)).stdout
        self.assertIn(b"Intervals: 2", plain)
        self.assertIn(b"seq=1 -> 2", plain)
        self.assertIn(b"refresh completed=unknown", plain)
        self.assertIn(b"refresh completed=2", plain)
        self.assertIn(b"connected_ipv4=2", plain)

    def test_intervals_skip_broken_boundaries_and_resume(self):
        incomplete = b"".join(periodic_batch(3).splitlines(keepends=True)[:-1])
        data = BATCHES[2] + BATCHES[3] + incomplete + periodic_batch(5) + periodic_batch(6, uptime_ms=3000) + periodic_batch(7, uptime_ms=3000)
        result = self.run_tool(data, extra=("--intervals",), expected=1)
        self.assertEqual(result["errors"], {"incomplete_snapshot": 1, "sequence_gap": 1, "uptime_decreased": 1})
        self.assertEqual([(i["first"]["seq"], i["last"]["seq"], i["span_seconds"]) for i in result["intervals"]], [(1, 2, 900), (6, 7, 0)])

    def test_intervals_localize_invalid_deltas(self):
        def frame(sequence, missed, joined, coalesced, failures):
            batch = periodic_batch(sequence, missed_intervals=missed, scheduler_failures=failures)
            selector = b" priority=interactive qtype=srv started="
            return extend_row(replace_fields(batch, selector, coalesced=coalesced), selector, refresh_joined=joined)

        data = frame(2, 5, 1, 4, 0) + frame(3, 2, 3, 5, REPORT.MAX_U64) + frame(4, 3, 4, 6, REPORT.MAX_U64)
        result = self.run_tool(data, extra=("--intervals",), expected=1)
        self.assertEqual(result["errors"], {"counter_decreased": 1, "invalid_refresh_delta": 1})
        self.assertEqual(result["warnings"], {"counter_saturated": 1})
        for label in ("meta.missed_intervals", "schedule/interactive/srv.refresh_joined"):
            self.assertEqual([i["counter_deltas"][label] for i in result["intervals"]], [None, 1])
            self.assertIsNone(result["aggregate_counter_deltas"][label])
        self.assertEqual([i["counter_deltas"]["meta.scheduler_failures"] for i in result["intervals"]], [None, None])

    def test_intervals_empty_input_errors_and_mode_conflicts(self):
        self.assertEqual(self.run_tool(BATCHES[0], extra=("--intervals",))["intervals"], [])
        self.assertEqual(self.run_tool(BATCHES[0], format="csv", extra=("--intervals",)).stdout, b"")
        self.assertEqual(self.run_tool(b"", extra=("--intervals",), expected=1)["errors"], {"no_complete_snapshots": 1})
        self.run_tool(extra=("--intervals", "--sessions"), expected=2)
        # A read error after the first pair must not expose a partial report.
        truncated = gzip.compress(DATA + periodic_batch(3))[:-5]
        for fmt in ("json", "csv", "text"):
            result = self.run_tool(truncated, format=fmt, extra=("--intervals",), expected=2)
            self.assertEqual(result.stdout, b"")

    def test_unterminated_record_and_oversized_record(self):
        report = self.run_tool(BATCHES[0][:-1], expected=1)
        self.assertIn("invalid_physical_record", report["errors"])
        oversized = METRICS[0][:-1] + b" ignored=" + b"x" * 70000 + b"\n"
        report = self.run_tool(oversized + b"".join(METRICS[1:48]), expected=1)
        self.assertIn("invalid_physical_record", report["errors"])

    def test_volume_includes_rejected_metrics_and_full_physical_lines(self):
        ordinary = b"[] [INFO] access text: metrics schema=1 " + b"x" * 70000 + b"\n"
        unknown = b"[] [INFO] metrics schema=2 example=1\n"
        # The extra unterminated row invalidates the second otherwise complete snapshot.
        oversized = METRICS[48].rstrip(b"\n") + b" extra=" + b"x" * 150000
        metrics = BATCHES[0] + unknown + BATCHES[1] + oversized
        report = self.run_tool(ordinary + metrics, expected=1)
        self.assertEqual(report["counts"]["rejected_snapshots"], 1)
        self.assertEqual(report["counts"]["input_bytes"], len(ordinary) + len(metrics))
        self.assertEqual(report["counts"]["metrics_bytes"], len(metrics))
        self.assertAlmostEqual(report["metrics_byte_percent"], 100 * len(metrics) / (len(ordinary) + len(metrics)))
        item, = report["instances"]
        self.assertEqual(item["complete_snapshots"], 1)
        self.assertEqual(item["complete_snapshot_bytes"], len(BATCHES[0]))
        self.assertEqual(item["mean_snapshot_bytes"], len(BATCHES[0]))

    def test_volume_without_metrics(self):
        for data, percent in [(b"", None), (b"just an access log\n", 0)]:
            with self.subTest(input_bytes=len(data)):
                report = self.run_tool(data, expected=1)
                self.assertEqual(report["counts"]["input_bytes"], len(data))
                self.assertEqual(report["counts"]["metrics_bytes"], 0)
                self.assertEqual(report["metrics_byte_percent"], percent)

    def test_sessions_pair_across_rotations_and_do_not_pair_reused_pids(self):
        first = worker_record("accept", GAME_ROUTE, LOGIN_NAME)
        end = worker_record("disconnect", ", type: game", ", reason: closed", time="2026-12-07 15:08:12 UTC+08:00")
        next_accept = worker_record("accept", ", type: transfer, vhost: next.example, dst: [2001:db8::20]:25565", LOGIN_NAME, session=NEXT_SESSION, source=PROXIED_SRC)
        old = self.root / "access.log.2.gz"
        active = self.root / "access.log"
        old.write_bytes(gzip.compress(first))
        active.write_bytes(end + first + next_accept)
        report = self.run_tool(paths=[active, old], extra=("--sessions",))
        self.assertEqual(report["counts"]["sessions"], 2)
        self.assertEqual(report["counts"]["session_lines"], 4)
        self.assertEqual(report["counts"]["session_bytes"], len(first) * 2 + len(end) + len(next_accept))
        self.assertEqual(report["counts"]["duplicate_lines"], 1)
        self.assertEqual(report["counts"]["accept_only"], 1)
        self.assertEqual(report["duration_seconds"], {"samples": 1, "min": 492, "mean": 492, "max": 492})
        self.assertEqual(report["by_type"], [{"type": "game", "paired": 1, "accept_only": 0, "end_only": 0},
                                             {"type": "transfer", "paired": 0, "accept_only": 1, "end_only": 0}])
        game, transfer = report["sessions"]
        self.assertEqual((game["session"], game["end_status"], game["end_reason"], game["vhost"]), (SESSION, "disconnect", "closed", "play.example"))
        self.assertEqual((transfer["session"], transfer["end_status"], transfer["vhost"]), (NEXT_SESSION, None, "next.example"))
        for private in ("192.0.2.10", "192.0.2.11", "192.0.2.20", "Alex"):
            self.assertNotIn(private, json.dumps(report))

    def test_sessions_read_split_endpoints_and_numeric_error_across_rotations(self):
        source = ("peer: [REDACTED], peer_port: 41234, peer_family: ipv4, proxy: accepted_trusted, "
                  "src: [REDACTED], src_port: 51024, src_family: ipv6")
        route = ", type: game, vhost: [REDACTED], dst: [REDACTED], dst_port: 64104, dst_ip: [REDACTED], dst_family: ipv6"
        ending = ", reason: error, errno: 1234, side: client, operation: send, read_eof: true, pending_bytes: 512"
        old = self.root / "access.log.1.gz"
        active = self.root / "access.log"
        old.write_bytes(gzip.compress(worker_record("accept", route, LOGIN_NAME, source=source)))
        active.write_bytes(worker_record("disconnect", ", type: game", ending, source=source, level="WARN")
                           + worker_record("accept", GAME_ROUTE, LOGIN_NAME, session=NEXT_SESSION))
        report = self.run_tool(paths=[active, old], extra=("--sessions",))
        self.assertEqual(report["counts"]["paired"], 1)
        redacted, legacy = report["sessions"]
        self.assertEqual((redacted["peer_family"], redacted["src_family"], redacted["dst_family"]), ("ipv4", "ipv6", "ipv6"))
        self.assertEqual((redacted["dst"], redacted["dst_port"], redacted["dst_ip"]), ("[REDACTED]", 64104, "[REDACTED]"))
        self.assertEqual((redacted["errno"], redacted["side"], redacted["operation"], redacted["read_eof"], redacted["pending_bytes"]),
                         ("1234", "client", "send", True, 512))
        self.assertIsNone(legacy["dst_candidates"])
        self.assertIsNone(redacted["dst_candidates"])
        self.assertEqual(report["by_destination_family"], [])
        self.assertIsNone(legacy["dst_family"])
        self.assertIsNone(legacy["dst_ip"])

    def test_session_relay_stats_survive_rotation_redaction_and_reversed_clock(self):
        accepted = backend_record(SESSION)
        source = "src: 192.0.2.10, src_port: 51024, src_family: ipv4"
        ending = (", reason: error, errno: EPIPE, side: client, operation: send, read_eof: true, pending_bytes: 219"
                  ", relay_ms: 10234, bytes_to_client: 1853421, bytes_to_upstream: 32847")
        closed = worker_record("disconnect", ", type: game", ending, level="WARN", time="2026-12-07 14:59:59 UTC+08:00", source=source)
        masked = subprocess.run([sys.executable, str(ROOT / "tools" / "redact-accept-log.py"), "-"], input=accepted + closed, stdout=subprocess.PIPE, check=True).stdout
        self.assertNotIn(b"192.0.2.10", masked)
        first, last = masked.splitlines(keepends=True)
        old = self.root / "access.log.1.gz"
        active = self.root / "access.log"
        old.write_bytes(gzip.compress(first))
        active.write_bytes(last + last)
        result = self.run_tool(paths=[active, old], extra=("--sessions",))
        self.assertEqual(result["counts"]["duplicate_lines"], 1)
        self.assertEqual(result["warnings"], {"session_clock_reversed": 1})
        row, = result["sessions"]
        self.assertIsNone(row["duration_seconds"])
        self.assertEqual((row["errno"], row["pending_bytes"], row["relay_ms"], row["bytes_to_client"], row["bytes_to_upstream"]), ("EPIPE", 219, 10234, 1853421, 32847))
        self.assertEqual(result["relay"], {"relay_samples": 1, "relay_sum_ms": 10234, "byte_samples": 1, "bytes_to_client": 1853421, "bytes_to_upstream": 32847})
        text = self.run_tool(masked, format="text", extra=("--sessions",)).stdout
        self.assertIn(b"Relay time=10234 ms (n=1), bytes to client=1853421, bytes to upstream=32847 (n=1)", text)

    def test_session_relay_stats_distinguish_missing_zero_and_partial_coverage(self):
        zeros = ", relay_ms: 0, bytes_to_client: 0, bytes_to_upstream: 0"
        maximum = ", bytes_to_client: 18446744073709551615, bytes_to_upstream: 1"
        data = (worker_record("disconnect", ", type: transfer", ", reason: closed" + zeros)
                + worker_record("disconnect", ", type: game", ", reason: idle" + maximum, session=NEXT_SESSION)
                + worker_record("disconnect", ", type: game", ", reason: closed", session=SESSION + "1")
                + worker_record("worker_exit", suffix=", exit_code: 0", session=SESSION + "2")
                + backend_record(SESSION + "3", status="reject_seedoverflow")
                + backend_record(SESSION + "4"))
        report = self.run_tool(data, extra=("--sessions",))
        self.assertEqual(report["relay"], {"relay_samples": 1, "relay_sum_ms": 0, "byte_samples": 2, "bytes_to_client": REPORT.MAX_U64, "bytes_to_upstream": 1})
        self.assertEqual([s["relay_ms"] for s in report["sessions"]], [0, None, None, None, None, None])
        self.assertEqual(report["sessions"][0]["coverage"], "end_only")
        csv_data = self.run_tool(data, extra=("--sessions",), format="csv").stdout
        rows = list(csv.DictReader(io.StringIO(csv_data.decode())))
        self.assertEqual([(r["relay_ms"], r["bytes_to_client"], r["bytes_to_upstream"]) for r in rows],
                         [("0", "0", "0"), ("", str(REPORT.MAX_U64), "1")] + [("", "", "")] * 4)
        unknown, known = self.run_tool(data, extra=("--sessions", "--by-backend"))["by_backend"]
        self.assertIsNone(unknown["dst"])
        self.assertEqual({k: unknown[k] for k in report["relay"]}, report["relay"])
        self.assertEqual((known["byte_samples"], known["bytes_to_client"], known["bytes_to_upstream"]), (0, None, None))

    def test_session_backend_relay_stats_count_each_valid_measurement_once(self):
        options = ("--sessions", "--by-backend")
        first = worker_record("disconnect", ", type: game", ", reason: closed, relay_ms: 18446744073709551, bytes_to_client: 3, bytes_to_upstream: 18446744073709551615")
        second = worker_record("disconnect", ", type: transfer", ", reason: idle, relay_ms: 10, bytes_to_client: 4, bytes_to_upstream: 1", session=NEXT_SESSION)
        data = (backend_record(SESSION) + first + first + backend_record(NEXT_SESSION, kind="transfer") + second
                + backend_record(SESSION + "1") + worker_record("disconnect", ", type: game", ", reason: closed, bytes_to_client: 5, bytes_to_upstream: 2", session=SESSION + "1")
                + backend_record(SESSION + "2", port=25566) + worker_record("disconnect", ", type: game", ", reason: closed", session=SESSION + "2"))
        result = self.run_tool(data, extra=options)
        self.assertEqual(result["relay"], {"relay_samples": 2, "relay_sum_ms": 18446744073709561, "byte_samples": 3, "bytes_to_client": 12, "bytes_to_upstream": REPORT.MAX_U64 + 3})
        first_group, old_group = result["by_backend"]
        self.assertEqual({k: first_group[k] for k in result["relay"]}, result["relay"])
        self.assertEqual((old_group["relay_samples"], old_group["relay_sum_ms"], old_group["byte_samples"], old_group["bytes_to_client"]), (0, None, 0, None))
        text = self.run_tool(data, extra=options, format="text").stdout
        self.assertIn(b"Relay time=N/A (n=0), bytes to client=N/A, bytes to upstream=N/A (n=0)", text)
        csv_data = self.run_tool(data, extra=options, format="csv").stdout
        rows = list(csv.DictReader(io.StringIO(csv_data.decode())))
        self.assertEqual([(r["relay_samples"], r["relay_sum_ms"], r["byte_samples"], r["bytes_to_client"]) for r in rows], [("2", "18446744073709561", "3", "12"), ("0", "", "0", "")])
        conflict = self.run_tool(data + first.replace(b"to_client: 3", b"to_client: 6"), extra=options, expected=1)
        self.assertEqual(conflict["errors"], {"conflicting_session_records": 1})
        self.assertEqual(conflict["relay"], {"relay_samples": 1, "relay_sum_ms": 10, "byte_samples": 2, "bytes_to_client": 9, "bytes_to_upstream": 3})

    def test_session_relay_stats_reject_invalid_suffixes(self):
        pair = ", bytes_to_client: 1, bytes_to_upstream: 2"
        for suffix in (", relay_ms: 5", ", bytes_to_client: 0", ", bytes_to_upstream: 3", ", relay_ms: -1" + pair, ", relay_ms: 18446744073709552" + pair,
                       pair + pair, pair + ", relay_ms: 1", ", bytes_to_client: 18446744073709551616, bytes_to_upstream: 0",
                       ", bytes_to_upstream: 0, bytes_to_client: 1", ", bytes_to_client: 0, bytes_to_upstream: 18446744073709551616"):
            with self.subTest(suffix=suffix):
                report = REPORT.SessionReport(1)
                line = worker_record("disconnect", ", type: game", ", reason: closed" + suffix)
                report.consume(line, {"input": "fixture", "line": 1}, len(line))
                self.assertEqual(report.errors, {"invalid_session_fields": 1})
        result = self.run_tool(worker_record("worker_exit", suffix=", exit_code: 0" + pair), extra=("--sessions",), expected=1)
        self.assertEqual(result["errors"], {"invalid_session_fields": 1, "no_sessions": 1})

    def test_session_backend_counts_sessions_once_across_reload_and_rotation(self):
        options = ("--sessions", "--by-backend")
        first = backend_record(SESSION, attempts=2, family="ipv6")
        old = self.root / "access.log.1.gz"
        active = self.root / "access.log"
        old.write_bytes(gzip.compress(first + b"[2026-12-07 15:00:01 UTC+08:00] [INFO] Configuration reloaded.\n"))
        active.write_bytes(first + worker_record("disconnect", ", type: game", ", reason: closed")
                           + backend_record(NEXT_SESSION, attempts=2, targets=2, kind="transfer")
                           + backend_record(SESSION + "1", attempts=3, targets=2, status="reject_dstnoconnect")
                           + worker_record("worker_exit", suffix=", exit_code: 0", session=SESSION + "1")
                           + backend_record(SESSION + "2", port=25566, attempts=1, targets=1))
        report = self.run_tool(paths=[active, old], extra=options)
        self.assertEqual(report["counts"]["duplicate_lines"], 1)
        self.assertNotIn("sessions", report)
        self.assertNotIn("by_vhost", report)
        group, single = report["by_backend"]
        self.assertEqual(group, {"dst": "play.example", "dst_port": 25565, "sessions": 3, "accepted": 2, "paired": 1, "accept_only": 1, "end_only": 1,
                                 "rejected": 1, "connected": 2, "ipv4": 1, "ipv6": 1, "family_unknown": 0, "attempts_reported": 3,
                                 "multi_attempt": 3, "srv_targets_reported": 2, "srv_failover_ok": 1, "relay_samples": 0, "relay_sum_ms": None,
                                 "byte_samples": 0, "bytes_to_client": None, "bytes_to_upstream": None})
        self.assertEqual((single["dst_port"], single["multi_attempt"], single["srv_failover_ok"]), (25566, 0, 0))
        self.assertEqual(sum(row["sessions"] for row in report["by_backend"]), report["counts"]["sessions"])

    def test_session_backend_preserves_aliases_ports_and_missing_evidence(self):
        options = ("--sessions", "--by-backend")
        data = (backend_record(SESSION, "[BACKEND-1]") + backend_record(NEXT_SESSION, "[BACKEND-2]")
                + backend_record(SESSION + "1", "[IP-1]") + backend_record(SESSION + "2", "[REDACTED]")
                + worker_record("accept", GAME_ROUTE, LOGIN_NAME, session=SESSION + "3")
                + worker_record("worker_exit", suffix=", signal: SIGKILL", session=SESSION + "4", level="WARN")
                + backend_record(SESSION + "5", port=None, status="reject_dstnoresolve"))
        groups = self.run_tool(data, extra=options)["by_backend"]
        self.assertEqual([row["dst"] for row in groups], ["[BACKEND-1]", "[BACKEND-2]", "[IP-1]", None, "play.example"])
        unknown = groups[3]
        self.assertEqual((unknown["dst_port"], unknown["sessions"], unknown["rejected"], unknown["family_unknown"]), (None, 3, 0, 1))
        self.assertEqual((unknown["attempts_reported"], unknown["multi_attempt"], unknown["srv_targets_reported"], unknown["srv_failover_ok"]), (0, None, 0, None))
        self.assertEqual((groups[4]["dst_port"], groups[4]["ipv4"], groups[4]["ipv6"], groups[4]["rejected"]), (None, None, None, 1))

    def test_session_backend_distinguishes_tcp_success_and_accepted_records(self):
        data = (backend_record(SESSION, attempts=2, targets=2, status="reject_rewritefailed")
                + backend_record(NEXT_SESSION, attempts=2, targets=2, status="reject_seedoverflow")
                + backend_record(SESSION + "1", attempts=2, targets=2, status="reject_dstnoconnect")
                + backend_record(SESSION + "2", attempts=1)
                + backend_record(SESSION + "2", attempts=1, status="reject_seedoverflow"))
        group, = self.run_tool(data, extra=("--sessions", "--by-backend"))["by_backend"]
        self.assertEqual((group["connected"], group["accepted"], group["rejected"], group["paired"]), (3, 1, 4, 1))
        self.assertEqual((group["ipv4"], group["ipv6"], group["multi_attempt"], group["srv_targets_reported"], group["srv_failover_ok"]), (3, 0, 3, 3, 2))

    def test_session_backend_display_and_validation(self):
        options = ("--sessions", "--by-backend")
        data = (backend_record(SESSION, "2001:db8::20", family="ipv6", attempts=2)
                + backend_record(NEXT_SESSION, "=example") + backend_record(SESSION + "1", "2001:db8::30", port=None, status="reject_dstnoresolve"))
        text = self.run_tool(data, extra=options, format="text").stdout
        self.assertIn(b"[2001:db8::20]:25565", text)
        self.assertIn(b"multi-attempt=1 (n=1), SRV failover OK=N/A (n=0)", text)
        self.assertIn(b"2001:db8::30  sessions=1", text)
        self.assertNotIn(b"front.example", text)
        csv_data = self.run_tool(data, extra=options, format="csv").stdout
        rows = list(csv.DictReader(io.StringIO(csv_data.decode())))
        self.assertEqual([(row["dst"], row["dst_port"]) for row in rows], [("2001:db8::20", "25565"), ("'=example", "25565"), ("2001:db8::30", "")])
        self.assertEqual((rows[0]["multi_attempt"], rows[0]["srv_failover_ok"], rows[1]["multi_attempt"]), ("1", "", ""))
        self.run_tool(data, extra=("--by-backend",), expected=2)
        self.run_tool(data, extra=(*options, "--max-sessions", "1"), expected=2)
        report = self.run_tool(data + backend_record(SESSION, "other.example"), extra=options, expected=1)
        self.assertEqual(report["errors"], {"conflicting_session_records": 1})
        self.assertEqual(sum(row["sessions"] for row in report["by_backend"]), 2)

    def test_session_candidate_families_survive_redaction_and_distinguish_identical_dials(self):
        source = "src: 192.0.2.10, src_port: 51024, src_family: ipv4"
        route = ", type: game, vhost: play.example, dst: backend.example, dst_port: 25565, dst_ip: 192.0.2.20, dst_family: ipv4, dst_candidates: "
        accepted = worker_record("accept", route + "dual, attempts: 2, connect_ms: 261", LOGIN_NAME, source=source)
        end = worker_record("disconnect", ", type: game", ", reason: closed", source=source)
        single = worker_record("accept", route + "ipv4_only", LOGIN_NAME, session=NEXT_SESSION, source=source)
        failed = worker_record("reject_dstnoconnect", route + "unknown", LOGIN_NAME, session=SESSION + "1", source=source, level="WARN")
        raw = accepted + end + single + failed
        redacted = subprocess.run([sys.executable, str(TOOL.with_name("redact-accept-log.py")), "-"], input=raw, capture_output=True, check=True, timeout=5).stdout
        self.assertNotIn(b"192.0.2.20", redacted)
        self.assertNotIn(b"backend.example", redacted.splitlines()[0])
        report = self.run_tool(redacted, extra=("--sessions",))
        self.assertEqual([(r["attempts"], r["connect_ms"]) for r in report["sessions"]], [(2, 261), (None, None), (None, None)])
        self.assertEqual(report["by_destination_family"], [
            {"dst_candidates": "dual", "dst_family": "ipv4", "accept": 1, "reject_dstnoconnect": 0},
            {"dst_candidates": "ipv4_only", "dst_family": "ipv4", "accept": 1, "reject_dstnoconnect": 0},
            {"dst_candidates": "unknown", "dst_family": "ipv4", "accept": 0, "reject_dstnoconnect": 1},
        ])
        plain = self.run_tool(redacted, format="text", extra=("--sessions",))
        self.assertIn(b"dual -> ipv4: 1 accepted, 0 connect failures", plain.stdout)
        exported = self.run_tool(redacted, format="csv", extra=("--sessions",))
        rows = csv.DictReader(io.StringIO(exported.stdout.decode()))
        self.assertEqual([row["dst_candidates"] for row in rows], ["dual", "ipv4_only", "unknown"])
        for invalid in ("ipv6_only", "other", "dual, attempts: 5, connect_ms: 5", "dual, attempts: 2"):
            malformed = worker_record("accept", route + invalid, LOGIN_NAME, source=source)
            report = self.run_tool(malformed, extra=("--sessions",), expected=1)
            self.assertEqual(report["errors"]["invalid_session_fields"], 1)

    def test_session_srv_targets(self):
        def record(attempts, targets):
            setup = ", type: game, vhost: a.example, dst: b.example, dst_port: 25566, dst_ip: 192.0.2.20, dst_family: ipv4, dst_candidates: dual"
            return worker_record("accept", setup + f", attempts: {attempts}, connect_ms: 980, srv_targets: {targets}", LOGIN_NAME,
                                 source="src: 192.0.2.14, src_port: 51024, src_family: ipv4")

        for attempts, targets in ((1, 1), (5, 2), (128, 32), (128, 128)):
            row, = self.run_tool(record(attempts, targets), extra=("--sessions",))["sessions"]
            self.assertEqual((row["attempts"], row["srv_targets"]), (attempts, targets))
        for attempts, targets in ((0, 1), (1, 0), (1, 2), (5, 1), (129, 128)):
            report = self.run_tool(record(attempts, targets), extra=("--sessions",), expected=1)
            self.assertEqual(report["errors"]["invalid_session_fields"], 1)

    def test_session_uses_split_numeric_dst_without_dst_ip(self):
        source = "src: 2001:db8::10, src_port: 51024, src_family: ipv6"
        route = ", type: game, vhost: play.example, dst: 2001:db8::20, dst_port: 25565, dst_family: ipv6, dst_candidates: ipv6_only"
        report = self.run_tool(worker_record("accept", route, LOGIN_NAME, source=source), extra=("--sessions",))
        row, = report["sessions"]
        self.assertEqual(row["dst_candidates"], "ipv6_only")
        self.assertEqual((row["dst"], row["dst_ip"], row["dst_port"], row["dst_family"]), ("2001:db8::20", "2001:db8::20", 25565, "ipv6"))
        self.assertNotIn("2001:db8::10", json.dumps(report))

    def test_session_reads_unresolved_destinations_from_old_and_new_logs(self):
        split = "src: 192.0.2.10, src_port: 51024, src_family: ipv4"
        for source, destination in (("src: 192.0.2.10:51024", ", dst: :0"), (split, ", dst: "), (split, "")):
            with self.subTest(source=source, destination=destination):
                row = worker_record("reject_dstnoresolve", ", type: game, vhost: play.example" + destination, LOGIN_NAME, source=source, level="WARN")
                report = self.run_tool(row, extra=("--sessions",))
                session, = report["sessions"]
                self.assertEqual((session["end_status"], session["dst"], session["dst_port"]), ("reject_dstnoresolve", None, None))

    def test_session_requires_split_dialed_address_family(self):
        source = "src: 192.0.2.10, src_port: 51024, src_family: ipv4"
        for status in ("accept", "reject_dstnoconnect", "reject_seedoverflow", "reject_rewritefailed"):
            with self.subTest(status=status):
                vhost = "" if status == "reject_rewritefailed" else ", vhost: play.example"
                route = ", type: game" + vhost + ", dst: 192.0.2.20, dst_port: 25565"
                row = worker_record(status, route, LOGIN_NAME, source=source, level="INFO" if status == "accept" else "WARN")
                report = self.run_tool(row, extra=("--sessions",), expected=1)
                self.assertEqual(report["errors"]["invalid_session_fields"], 1)

    def test_session_pairs_redacted_source_addresses(self):
        sources = (
            "src: [REDACTED]:51024",
            "src: 192.0.2.x:xxxxx",
            "src: hidden client",
            "src: client,masked",
            "src: ",
            "peer: private proxy, proxy: accepted_trusted, src: hidden client",
        )
        for source in sources:
            with self.subTest(source=source):
                accept = worker_record("accept", GAME_ROUTE, LOGIN_NAME, source=source)
                end = worker_record("disconnect", ", type: game", ", reason: closed", source=source)
                report = self.run_tool(accept + end, extra=("--sessions",))
                self.assertEqual(report["counts"]["session_lines"], 2)
                self.assertEqual(report["counts"]["paired"], 1)
                session, = report["sessions"]
                self.assertEqual((session["session"], session["end_reason"]), (SESSION, "closed"))

    def test_session_worker_exit_fallback_and_setup_rejection(self):
        accept = worker_record("accept", GAME_ROUTE, LOGIN_NAME, source=PROXIED_SRC)
        rejected = worker_record("reject_rewritefailed", ", type: game, dst: 192.0.2.20:25565", LOGIN_NAME, source=PROXIED_SRC, level="WARN")
        reaped = worker_record("worker_exit", suffix=", signal: SIGKILL", source=PROXIED_SRC, level="WARN")
        other_accept = worker_record("accept", GAME_ROUTE, LOGIN_NAME, session=NEXT_SESSION)
        other_exit = worker_record("worker_exit", suffix=", exit_code: 0", session=NEXT_SESSION)
        no_exit_status = worker_record("worker_exit", suffix=", reason: unknown", session=SESSION.replace("/37", "/38"), level="WARN")
        report = self.run_tool(reaped + rejected + accept + other_accept + other_exit + no_exit_status, extra=("--sessions",))
        setup_failed, fallback, unknown = report["sessions"]
        self.assertEqual(report["end_statuses"], {"reject_rewritefailed": 1, "worker_exit": 2})
        self.assertEqual(report["counts"]["end_only"], 1)
        self.assertEqual(report["duration_seconds"]["samples"], 0)
        self.assertEqual((setup_failed["end_status"], setup_failed["worker_signal"], setup_failed["vhost"]), ("reject_rewritefailed", "SIGKILL", "play.example"))
        self.assertEqual((fallback["end_status"], fallback["worker_exit_code"], fallback["duration_seconds"]), ("worker_exit", 0, None))
        self.assertEqual((unknown["type"], unknown["worker_exit_reason"]), (None, "unknown"))

    def test_session_duration_uses_wall_time_and_handles_missing_or_reversed_clocks(self):
        finished = []
        for index, time in enumerate(("2026-12-07 07:00:00 UTC+00:00", "2026-12-07 14:59:59 UTC+08:00", ""), start=1):
            session = SESSION.replace("/37", "/" + str(index))
            finished.append(worker_record("accept", GAME_ROUTE, LOGIN_NAME, session=session))
            finished.append(worker_record("disconnect", ", type: game", ", reason: error, errno: ECONNRESET", session=session, time=time, level="WARN"))
        report = self.run_tool(b"".join(finished), extra=("--sessions",))
        self.assertEqual(report["warnings"], {"session_clock_reversed": 1})
        self.assertEqual(report["disconnect_reasons"], {"error": 3})
        self.assertEqual([row["errno"] for row in report["sessions"]], ["ECONNRESET"] * 3)
        self.assertEqual([row["duration_seconds"] for row in report["sessions"]], [0, None, None])

    def test_session_mode_ignores_legacy_and_short_records_and_leaves_metrics_usable(self):
        short = b"[] [WARN] src: 192.0.2.5:25, type: motd, vhost: play.example, worker_pid: 1, status: reject_vhostinvalid\n"
        legacy = b"[] [INFO] src: 192.0.2.5:25, type: game, vhost: play.example, dst: 192.0.2.20:25565, status: accept, username: User, worker_pid: 18432, status: note\n"
        admission = b"[] [WARN] src: 192.0.2.5:25, status: abort_init, worker_pid: 1, status: reject_vhostinvalid\n"
        keyed = worker_record("disconnect", ", type: transfer", ", reason: idle", session=NEXT_SESSION)
        unkeyed = worker_record("accept", GAME_ROUTE, LOGIN_NAME, session=None)
        mixed = short + legacy + admission + keyed + unkeyed
        session_report = self.run_tool(mixed, extra=("--sessions",))
        self.assertEqual(session_report["counts"]["ignored_lines"], 3)
        self.assertEqual(session_report["counts"]["unkeyed_lines"], 1)
        self.assertEqual(session_report["disconnect_reasons"], {"idle": 1})
        self.assertEqual(session_report["sessions"][0]["coverage"], "end_only")
        metrics = self.run_tool(BATCHES[0] + mixed)
        self.assertEqual(metrics["counts"]["complete_snapshots"], 1)
        self.assertEqual(metrics["counts"]["ignored_lines"], 5)
        empty = self.run_tool(BATCHES[0] + short + legacy + unkeyed, extra=("--sessions",), expected=1)
        self.assertEqual(empty["errors"], {"no_sessions": 1})

    def test_session_labels_inside_access_values(self):
        vhost = "play.example, status: observed, worker_pid: 1, status: draft"
        accept = worker_record("accept", GAME_ROUTE.replace("play.example", vhost), LOGIN_NAME + ", status: ready")
        end = worker_record("disconnect", ", type: game", ", reason: closed")
        reject = worker_record("reject_vhostinvalid", ", type: game, vhost: " + vhost, LOGIN_NAME, session=NEXT_SESSION, level="WARN")
        report = self.run_tool(accept + reject + end, extra=("--sessions",))
        self.assertEqual(report["warnings"], {})
        self.assertEqual(report["counts"]["session_lines"], 3)
        self.assertEqual([(row["vhost"], row["coverage"]) for row in report["sessions"]], [(vhost, "paired"), (vhost, "end_only")])

    def test_session_ambiguous_boundary_is_counted_and_skipped(self):
        first = worker_record("reject_vhostinvalid", ", type: game, vhost: play.example", LOGIN_NAME, level="WARN")
        second = worker_record("reject_vhostinvalid", ", type: game, vhost: next.example", LOGIN_NAME, session=NEXT_SESSION, level="WARN")
        separator = b", worker_pid: "
        ambiguous = first.rstrip(b"\n") + separator + second.split(separator, 1)[1]
        report = self.run_tool(ambiguous + second, extra=("--sessions",))
        self.assertEqual(report["warnings"], {"ambiguous_session_record": 1})
        self.assertEqual(report["counts"]["ambiguous_lines"], 1)
        self.assertEqual([(row["session"], row["vhost"]) for row in report["sessions"]], [(NEXT_SESSION, "next.example")])
        exported = self.run_tool(ambiguous + second, extra=("--sessions",), format="csv")
        self.assertIn(b"1 validation warnings", exported.stderr)

    def test_session_checks_physical_record_before_fields(self):
        missing_reason = worker_record("disconnect", ", type: game").rstrip(b"\n")
        oversized = missing_reason + b", reason: " + b"x" * REPORT.MAX_RECORD_BYTES + b"\n"
        nonprintable = missing_reason + b", reason: \x00\n"
        regular = worker_record("disconnect", ", type: game", ", reason: closed")
        report = self.run_tool(oversized + nonprintable + regular, extra=("--sessions",), expected=1)
        self.assertEqual(report["errors"], {"invalid_physical_record": 2})
        self.assertEqual(report["counts"]["session_lines"], 1)
        self.assertEqual(report["counts"]["input_bytes"], len(oversized) + len(nonprintable) + len(regular))

    def test_session_checks_levels_against_worker_outcomes(self):
        outcomes = (
            ("accept", GAME_ROUTE, LOGIN_NAME, ("INFO",)),
            ("reject_vhostinvalid", ", type: game, vhost: play.example", LOGIN_NAME, ("WARN",)),
            ("disconnect", ", type: game", ", reason: idle", ("INFO",)),
            ("disconnect", ", type: game", ", reason: error, errno: EIO", ("WARN",)),
            ("worker_exit", "", ", exit_code: 0", ("INFO",)),
            ("worker_exit", "", ", exit_code: 1", ("WARN",)),
            ("worker_exit", "", ", reason: unknown", ("WARN",)),
            ("worker_exit", "", ", signal: SIGKILL", ("WARN",)),
            ("worker_exit", "", ", signal: SIGINT", ("INFO", "WARN")),
            ("worker_exit", "", ", signal: 15", ("INFO", "WARN")),
        )
        for status, fields, suffix, allowed in outcomes:
            for level in ("INFO", "WARN", "CRIT"):
                with self.subTest(status=status, suffix=suffix, level=level):
                    record = worker_record(status, fields, suffix, level=level)
                    report = REPORT.SessionReport(1)
                    report.consume(record, {"input": "fixture", "line": 1}, len(record))
                    self.assertEqual(report.errors, {} if level in allowed else {"invalid_session_level": 1})
                    self.assertEqual(report.counts["session_lines"], int(level in allowed))

    def test_session_rejects_conflicting_or_malformed_records(self):
        accepted = worker_record("accept", GAME_ROUTE, LOGIN_NAME)
        wrong_pid = worker_record("disconnect", ", type: game", ", reason: closed", pid=18433)
        bad_id = worker_record("disconnect", ", type: game", ", reason: closed", session=SESSION.replace("/37", "/18446744073709551616"))
        bad_reason = worker_record("disconnect", ", type: game", ", reason: idle, errno: EIO", session=NEXT_SESSION)
        incomplete = worker_record("worker_exit", suffix=", signal: 9", session=NEXT_SESSION).rstrip(b"\n")
        report = self.run_tool(accepted + wrong_pid + bad_id + bad_reason + incomplete, extra=("--sessions",), expected=1)
        self.assertEqual(report["errors"], {"conflicting_session_records": 1, "invalid_worker_identity": 1, "invalid_session_fields": 1,
                                            "invalid_physical_record": 1, "no_sessions": 1})
        self.assertFalse(report["sessions"])

    def test_session_text_csv_and_state_limit(self):
        denied = worker_record("reject_vhostinvalid", ", type: transfer, vhost: +unused.example", LOGIN_NAME, level="WARN")
        old_client = worker_record("reject_gamerelay_13w41*", ", type: game", session=NEXT_SESSION, level="WARN")
        plain = self.run_tool(denied + old_client, extra=("--sessions",), format="text")
        self.assertIn(b"2 total, 0 paired, 0 accept-only, 2 end-only", plain.stdout)
        self.assertIn(b"reject_gamerelay_13w41*", plain.stdout)
        exported = self.run_tool(paths=["-"], stdin=gzip.compress(denied + old_client), extra=("--sessions",), format="csv")
        rows = list(csv.DictReader(io.StringIO(exported.stdout.decode())))
        self.assertEqual([(r["vhost"], r["end_status"]) for r in rows], [("'+unused.example", "reject_vhostinvalid"), ("", "reject_gamerelay_13w41*")])
        limited = self.run_tool(denied + old_client, extra=("--sessions", "--max-sessions", "1"), expected=2)
        self.assertIn(b"session limit exceeded", limited.stderr)


if __name__ == "__main__":
    unittest.main()
