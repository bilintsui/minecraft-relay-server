#!/usr/bin/env python3
"""Offline reporting for mcrelay schema-1 Metrics and long-session logs (Python 3.8+)."""

import argparse
from collections import Counter
from contextlib import ExitStack
from dataclasses import dataclass, field
from datetime import datetime
import csv
import gzip
import io
import ipaddress
import json
import math
from pathlib import Path
import re
import shutil
import sys
import tempfile
import zlib

# Frozen schema-1 baseline from doc/information/metrics.md. No repository files
# are needed at runtime; later optional trailing fields remain compatible.
FIELDS = {
    'meta': (
        'reason lines pid started_mono_sec started_mono_nsec uptime_ms missed_intervals '
        'scheduler_failures logger_errors format_drops'
    ),
    'listener': (
        'accepted_total accept_capacity_rejected_total accept_fd_exhausted_total '
        'connection_track_failure_total connections_current connections_high_water connection_limit '
        'worker_spawn_total worker_fork_failure_total worker_capacity_refusal_total workers_current '
        'workers_high_water worker_limit listener_saturation_total'
    ),
    'capacity/storage': (
        'cache_entries_current cache_entries_high_water cache_entry_limit cache_owned_bytes_current '
        'cache_owned_bytes_high_water cache_owned_byte_limit cache_result_byte_limit '
        'assemblies_nonterminal_current assembly_owned_bytes_current assembly_owned_bytes_high_water '
        'assembly_owned_byte_limit cache_saturation_total assembly_saturation_total'
    ),
    'capacity/supervisor': (
        'jobs_current jobs_high_water job_limit interactive_reserve jobs_queued jobs_sending '
        'jobs_dispatched jobs_retry_wait jobs_complete jobs_background jobs_interactive '
        'orphaned_dispatched_current queue_background_current queue_background_high_water '
        'queue_interactive_current queue_interactive_high_water interests_background_current '
        'interests_interactive_current helper_limit supervisor_saturation_total'
    ),
    'schedule': (
        'started coalesced complete fresh bad_argument io limit memory time limit_interest_count '
        'limit_background_admission limit_total_admission limit_entry_reference'
    ),
    'attempt': (
        'dispatched response_ok response_bad_argument response_limit response_malformed response_memory '
        'response_nodata response_not_found response_permanent response_temporary response_truncated '
        'failure_exit failure_io failure_protocol failure_timeout retry_scheduled orphan_response_ok '
        'orphan_response_bad_argument orphan_response_limit orphan_response_malformed '
        'orphan_response_memory orphan_response_nodata orphan_response_not_found '
        'orphan_response_permanent orphan_response_temporary orphan_response_truncated '
        'completion_enqueued completion_taken attempt_abandoned_shutdown completion_abandoned_shutdown '
        'jobs_dispatched_current jobs_complete_current'
    ),
    'cache': (
        'acquire_created acquire_reused acquire_bad_argument acquire_reference_limit acquire_entry_limit '
        'acquire_id_limit acquire_owned_byte_limit acquire_memory publish_stored publish_transient '
        'publish_bad_argument publish_invalid publish_limit publish_memory publish_time '
        'publish_limit_result_bytes publish_limit_owned_bytes value_positive value_nxdomain value_nodata '
        'expiry_positive expiry_nxdomain expiry_nodata resident_positive resident_nxdomain '
        'resident_nodata'
    ),
    'assembly': (
        'create_ok create_bad_argument create_limit create_memory limit_result_shape limit_result_bytes '
        'limit_budget_bytes terminal_complete terminal_bad_argument terminal_limit terminal_memory '
        'terminal_protocol abandoned nonterminal_current'
    ),
    'route': (
        'requests_started resolution_local resolution_bypass resolution_immediate resolution_waited '
        'outcome_ready outcome_contradictory outcome_limit outcome_memory outcome_no_route '
        'outcome_service_unavailable outcome_timeout outcome_unavailable outcome_abandoned '
        'outcome_shutdown outcome_internal_error pending_current pending_high_water release_failure '
        'selected_ipv4 selected_ipv6'
    ),
    'helper': (
        'failure_exit failure_io failure_protocol failure_spawn failure_timeout spawn_attempt '
        'spawn_success recovery_success_streak recovery_stable_uptime observation_dropped state_idle '
        'state_sending state_busy state_backoff state_shutting_down state_stopped'
    ),
}

CONNECT_BUCKETS = {family: tuple("connect_{}_le_{}".format(family, ms) for ms in (10, 50, 250, 1000)) for family in ("ipv4", "ipv6")}
CONNECT_OUTCOMES = ("ok", "refused", "timeout", "error", "cancelled")
RELAY_OUTCOMES = ("relay_closed", "relay_idle", "relay_error", "relay_interrupted")
SESSION_FIELDS = (tuple("connect_{}_{}".format(family, key) for family in ("ipv4", "ipv6") for key in CONNECT_OUTCOMES + ("samples", "sum_us"))
                  + RELAY_OUTCOMES + ("relay_samples", "relay_sum_us", "relay_to_client_bytes", "relay_to_upstream_bytes"))
DIAL_FIELDS = ("dial_multiple", "dial_fallback_ok", "dial_budget_limited")
FAILOVER_FIELDS = ("srv_failover_started", "srv_failover_ok", "srv_failover_unavailable", "srv_failover_limited")
DIAL_SUBSETS = (("dial_fallback_ok", "dial_multiple"), ("srv_failover_started", "dial_multiple"),
                ("srv_failover_ok", "srv_failover_started"), ("srv_failover_ok", "dial_fallback_ok"))
REFRESH_GAUGES = ("interests_refresh_current", "refresh_entries_current", "refresh_pending_current", "refresh_backoff_current")
REFRESH_COUNTERS = ("refresh_completed_total", "refresh_failed_total")
REFRESH_FIELDS = REFRESH_GAUGES + REFRESH_COUNTERS + ("refresh_transient_current",)
REFRESH_SCHEDULE = ("refresh_started", "refresh_coalesced", "refresh_joined")
REFRESH_SUBSETS = {"background": {"refresh_started": "started", "refresh_coalesced": "coalesced"}, "interactive": {"refresh_joined": "coalesced"}}
OPTIONAL_FIELDS = {
    **{("histogram", "route_ms", mode): CONNECT_BUCKETS["ipv4"] + CONNECT_BUCKETS["ipv6"] + FAILOVER_FIELDS for mode in ("short", "worker")},
    ("listener",): ("worker_reports_received_total", "worker_reports_missing_total", "worker_reports_invalid_total", "worker_reports_unfinished_total"),
    ("route", "short"): SESSION_FIELDS + ("local_replies_sent",) + DIAL_FIELDS,
    ("route", "worker"): SESSION_FIELDS + DIAL_FIELDS,
    ("capacity", "supervisor"): REFRESH_FIELDS,
    **{("schedule", priority, qtype): REFRESH_SCHEDULE for priority in REFRESH_SUBSETS for qtype in ("a", "aaaa", "srv", "other")},
}

HISTOGRAM_FIELDS = {
    'dispatch_wait_ms': 'le_1 le_5 le_10 le_25 le_50 le_100 le_250 le_500 le_1000 le_2000 le_5000 le_10000 le_30000 le_inf count sum_us sample_errors',
    'attempt_ms': 'le_1 le_5 le_10 le_25 le_50 le_100 le_250 le_500 le_1000 le_2000 le_5000 le_10000 le_30000 le_inf count sum_us sample_errors',
    'ttl_seconds': 'le_0 le_1 le_5 le_30 le_60 le_300 le_1800 le_3600 le_21600 le_86400 le_604800 le_2592000 le_inf count sum_seconds',
    'assembly_bytes': 'le_0 le_64 le_256 le_1024 le_4096 le_16384 le_65536 le_262144 le_1048576 le_inf count sum_bytes',
    'route_ms': 'le_1 le_5 le_10 le_25 le_50 le_100 le_250 le_500 le_1000 le_2000 le_5000 le_10000 le_30000 le_inf count sum_us sample_errors',
}

MAX_U64 = (1 << 64) - 1
MAX_RECORD_BYTES = 65536
MAX_MESSAGE_BYTES = 2048
COMMON = ("schema", "seq", "family", "instance")
DELIVERY = ("missed_intervals", "scheduler_failures", "logger_errors", "format_drops")
PREFIX = re.compile(rb"^\[([^\]\r\n]*)\] \[(CRIT|WARN|INFO)\] (.*)$")
TOKEN = re.compile(r"^[a-z][a-z0-9_]*=[!-<>-~]+$")
DECIMAL = re.compile(r"^[0-9]{1,20}$")
INSTANCE = re.compile(r"^([0-9]{1,20})-([0-9]{1,20})-([0-9]{1,20})$")
STARTUP = re.compile(r"^Starting mcrelay (v[!-~]+) on PID ([0-9]+)\.\.\.$")
RELOADS = {b"Configuration reloaded.": "configuration", b"Local static host table reloaded.": "hosts", b"Local static host table reloaded automatically.": "hosts_auto"}
REASONS = {"startup", "periodic", "reconfigure", "disable", "shutdown"}
# Client endpoint text can be redacted. The report retains its address family.
ACCESS_ENDPOINT = rb"[^,]*(?:,(?! )[^,]*)*"
ACCESS_SOURCE = re.compile(
    rb"(?:peer: " + ACCESS_ENDPOINT + rb"(?:, peer_port: [0-9]{1,5}, peer_family: (?P<peer_family>ipv[46]))?, "
    rb"proxy: (?:accepted_trusted|accepted_untrusted|ignored_untrusted|unknown), )?"
    rb"src: " + ACCESS_ENDPOINT + rb"(?:, src_port: [0-9]{1,5}, src_family: (?P<src_family>ipv[46]))?(?=, )")
WORKER_ACCESS_PREFIX = (b", type: game, ", b", type: transfer, ", b", worker_pid: ")
WORKER_BOUNDARY = re.compile(r", worker_pid: ([^,]*(?:, session: [^,]*)?), status: ([^, ]+)(?=, |$)")
WORKER_IDENTITY = re.compile(r"([0-9]{1,10})(?:, session: (" + r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/([1-9][0-9]{0,19})))?")
WORKER_TYPE = r", type: (?P<type>game|transfer)"
WORKER_VHOST = r", vhost: (?P<vhost>.*)"
WORKER_DST = re.compile(
    r"(?P<dst>[^,]*(?:,(?! )[^,]*)*)(?:, dst_port: (?P<dst_port>[0-9]{1,5})(?:, dst_ip: (?P<dst_ip>[^,]*(?:,(?! )[^,]*)*))?"
    r"(?:, dst_family: (?P<dst_family>ipv[46])(?:, dst_candidates: (?P<dst_candidates>ipv[46]_only|dual|unknown)"
    r"(?:, attempts: (?P<attempts>[1-9][0-9]{0,2}), connect_ms: (?P<connect_ms>[0-9]{1,20})(?:, srv_targets: (?P<srv_targets>[1-9][0-9]{0,2}))?)?)?)?)?")
LEGACY_DST = re.compile(r"(?P<dst>.*):(?P<dst_port>[0-9]{1,5})")
WORKER_ROUTE_STATUSES = ("accept", "reject_dstnoresolve", "reject_dstnoconnect", "reject_seedoverflow")
# The worker measures microseconds and reserves UINT64_MAX for a missing time sample.
RELAY_LIMITS = {"relay_ms": (MAX_U64 - 1) // 1000, "bytes_to_client": MAX_U64, "bytes_to_upstream": MAX_U64}
WORKER_LOG_FIELDS = {
    **{status: (WORKER_TYPE + WORKER_VHOST, r", username: .*") for status in WORKER_ROUTE_STATUSES},
    "reject_vhostinvalid": (WORKER_TYPE + WORKER_VHOST, r", username: .*"),
    "reject_rewritefailed": (WORKER_TYPE, r", username: .*"),
    **{status: (r", type: (?P<type>game)", "") for status in ("reject_gamerelay_oldclient", "reject_gamerelay_12w17a", "reject_gamerelay_13w41*")},
    "reject_unidentproto": ("", ""),
    "disconnect": (WORKER_TYPE, r", reason: (?P<reason>closed|idle|error)(?:, errno: (?P<errno>E[A-Z0-9_]+|[1-9][0-9]{0,9}))?"
                   r"(?:, side: (?P<side>client|upstream))?(?:, operation: (?P<operation>validate|clock_gettime|fcntl|poll|poll_event|recv|send|shutdown))?"
                   r"(?:, read_eof: (?P<read_eof>true|false))?(?:, pending_bytes: (?P<pending_bytes>[0-9]{1,20}))?"
                   r"(?:(?:, relay_ms: (?P<relay_ms>[0-9]{1,20}))?, bytes_to_client: (?P<bytes_to_client>[0-9]{1,20}), bytes_to_upstream: (?P<bytes_to_upstream>[0-9]{1,20}))?"),
    "worker_exit": ("", r", (?:signal: (?P<signal>SIG[A-Z0-9]+|[1-9][0-9]{0,2})|exit_code: (?P<exit_code>[0-9]{1,3})|reason: (?P<reason>unknown))"),
}
LEGACY_LOGIN_BOUNDARY = re.compile(
    r", status: (" + "|".join(re.escape(status) for status, (_, suffix) in WORKER_LOG_FIELDS.items() if suffix.startswith(", username: ")) + r"), username: ")


def schema_rows():
    rows = {}

    def add(family, dimensions=(), fields=None):
        identity = (family,) + tuple(value for key, value in dimensions)
        rows[identity] = (dimensions, tuple((fields or FIELDS[family]).split()))

    add("meta")
    add("listener")
    for scope in ("storage", "supervisor"):
        add("capacity", (("scope", scope),), FIELDS["capacity/" + scope])
    for priority in ("background", "interactive"):
        for qtype in ("a", "aaaa", "srv", "other"):
            add("schedule", (("priority", priority), ("qtype", qtype)))
    for family in ("attempt", "cache", "assembly"):
        for qtype in ("a", "aaaa", "srv") + (("other",) if family == "cache" else ()):
            add(family, (("qtype", qtype),))
    for mode in ("short", "worker"):
        add("route", (("request_mode", mode),))
    add("helper")
    for name, fields in HISTOGRAM_FIELDS.items():
        if name == "dispatch_wait_ms":
            dimensions = [(("priority", p), ("qtype", q)) for p in ("background", "interactive") for q in ("a", "aaaa", "srv")]
        elif name == "ttl_seconds":
            dimensions = [(("qtype", q), ("payload_kind", k)) for q in ("a", "aaaa", "srv") for k in ("positive", "nxdomain", "nodata")]
        elif name == "route_ms":
            dimensions = [(("request_mode", mode),) for mode in ("short", "worker")]
        else:
            dimensions = [(("qtype", q),) for q in ("a", "aaaa", "srv")]
        for values in dimensions:
            add("histogram", (("name", name),) + values, fields)
    return rows


ROWS = schema_rows()
BY_FAMILY = {}
for _identity, (_dimensions, _fields) in ROWS.items():
    BY_FAMILY.setdefault(_identity[0], []).append((_identity, _dimensions, _fields))


def counter(identity, key):
    family = identity[0]
    if family == "meta":
        return key in DELIVERY
    if family in ("listener", "capacity"):
        return key.endswith("_total")
    if family == "attempt":
        return not key.endswith("_current")
    if family == "cache":
        return not key.startswith("resident_")
    if family == "assembly":
        return key != "nonterminal_current"
    if family == "route":
        return key not in ("pending_current", "pending_high_water")
    if family == "helper":
        return not key.startswith("state_")
    return family in ("schedule", "histogram")


def capacity_limit(identity, key):
    return not counter(identity, key) and (key.endswith("_limit") or key == "interactive_reserve")


def invalid_dial_subsets(rows, mode, previous=None):
    def identity(key):
        return ("histogram", "route_ms", mode) if key in FAILOVER_FIELDS else ("route", mode)

    def count(key):
        row = identity(key)
        value = rows[row].get(key, MAX_U64)
        baseline = previous[row].get(key, MAX_U64) if previous is not None else 0
        return value - baseline if baseline <= value < MAX_U64 else None

    for key, total in DIAL_SUBSETS:
        part, whole = count(key), count(total)
        if part is not None and whole is not None and part > whole:
            yield "/".join(identity(key)) + "." + key


def timestamp(text):
    if not text:
        return None
    return datetime.strptime(text, "%Y-%m-%d %H:%M:%S UTC%z").isoformat()


def parse_bound(text):
    try:
        if " UTC" in text:
            return datetime.strptime(text, "%Y-%m-%d %H:%M:%S UTC%z")
        if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,6})?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})", text):
            return datetime.strptime(re.sub("[Zz]$", "+00:00", text.replace("T", " ")), "%Y-%m-%d %H:%M:%S" + (".%f" if "." in text else "") + "%z")
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected a timestamp with an explicit time zone")


@dataclass(frozen=True)
class Selection:
    instance: object = None
    since: object = None
    until: object = None

    def matches(self, name, time):
        if self.instance and self.instance != name:
            return False
        if self.since is None and self.until is None:
            return True
        if not time:
            return False
        instant = datetime.fromisoformat(time)
        return (self.since is None or instant >= self.since) and (self.until is None or instant <= self.until)

    def bounds(self):
        return {"instance": self.instance, "since": self.since and self.since.isoformat(), "until": self.until and self.until.isoformat()}


def numbers(values):
    return all(DECIMAL.fullmatch(value) and int(value) <= MAX_U64 for value in values)


@dataclass
class Batch:
    sequence: int
    location: dict
    time: object
    rows: dict = field(default_factory=dict)
    bad: bool = False
    byte_count: int = 0
    reload_serial: int = 0


@dataclass
class Instance:
    name: str
    version: object
    version_source: object
    startup: object = None
    batch: object = None
    previous: object = None  # Full input, including snapshots outside the requested window.
    first: object = None
    last: object = None
    timing: set = field(default_factory=set)
    rejected: int = 0
    pairs: int = 0
    periodic_pairs: int = 0
    reloads: int = 0
    boundaries: list = field(default_factory=list)
    backlog: object = None
    peaks: dict = field(default_factory=dict)
    unknown: set = field(default_factory=set)
    count: int = 0
    snapshot_bytes: int = 0
    reasons: Counter = field(default_factory=Counter)
    interval_min: object = None
    interval_max: object = None
    gaps: int = 0


def snapshot_window(state, first, last, unknown, interval=False):
    deltas, current, limits = {}, {}, {}
    changes = {}
    for identity, row in last.rows.items():
        for key in OPTIONAL_FIELDS.get(identity, ()):
            if key not in row and counter(identity, key):
                label = "/".join(identity) + "." + key
                deltas[label] = None
        for key, value in row.items():
            if not isinstance(value, int):
                continue
            label = "/".join(identity) + "." + key
            if counter(identity, key):
                deltas[label] = None if label in unknown else value - first.rows[identity][key]
            elif capacity_limit(identity, key):
                limits[label] = value
            elif key != "uptime_ms" and identity != ("meta",):
                current[label] = value
                if interval and not key.endswith("_high_water"):
                    changes[label] = value - first.rows[identity][key] if key in first.rows[identity] else None
    histograms = {}
    for identity in ROWS:
        if identity[0] != "histogram":
            continue
        prefix = "/".join(identity) + "."
        fields = {key: deltas[prefix + key] for key in ROWS[identity][1]}
        unit, sum_key = ("ms", "sum_us") if "sum_us" in fields else ("seconds", "sum_seconds") if "sum_seconds" in fields else ("bytes", "sum_bytes")
        count = fields["count"]
        valid = all(value is not None for value in fields.values())
        mean = fields[sum_key] / count / (1000 if unit == "ms" else 1) if valid and count else None
        upper_bounds = {}
        for percentile in (50, 95, 99):
            bound = next((key[3:] for key, value in fields.items() if key.startswith("le_") and value * 100 >= count * percentile), None) if valid and count else None
            upper_bounds["p" + str(percentile)] = int(bound) if bound not in (None, "inf") else None
        histograms["/".join(identity[1:])] = {"count": count, "unit": unit, "mean": mean, "percentile_upper_bounds": upper_bounds,
                                             "sample_errors": fields.get("sample_errors", 0)}
    span_ms = last.rows[("meta",)]["uptime_ms"] - first.rows[("meta",)]["uptime_ms"]
    item = {"instance": state.name, "version": state.version, "version_source": state.version_source,
            "first": {"seq": first.sequence, "time": first.time, "reason": first.rows[("meta",)]["reason"]},
            "last": {"seq": last.sequence, "time": last.time, "reason": last.rows[("meta",)]["reason"]}}
    if interval:
        return {**item, "span_seconds": span_ms / 1000, "counter_deltas": deltas, "current": current, "gauge_changes": changes, "limits": limits, "histograms": histograms}
    return {
        **item, "complete_snapshots": state.count, "reasons": dict(state.reasons), "span_seconds": span_ms / 1000 if span_ms >= 0 else None,
        "complete_snapshot_bytes": state.snapshot_bytes, "mean_snapshot_bytes": state.snapshot_bytes / state.count,
        "sequence_gaps": state.gaps,
        "periodic_spacing_ms": {"min": state.interval_min, "max": state.interval_max},
        "counter_deltas": deltas, "current": current, "lifetime_peaks": {key: value for key, value in state.peaks.items() if key.endswith("_high_water")},
        "sampled_gauge_peaks": {key: state.peaks[key] for key in current if not key.endswith("_high_water")},
        "limits": limits, "histograms": histograms,
    }


def delivery_review(item, state, cadence):
    failed, incomplete, review = [], [], sorted(state.timing)
    span = state.last.rows[("meta",)]["uptime_ms"] - state.first.rows[("meta",)]["uptime_ms"] if item["span_seconds"] is not None else None
    expected = span // (cadence * 1000) if cadence and span is not None else None
    if cadence is None:
        incomplete.append("missing_cadence")
    elif cadence > 3600:
        failed.append("cadence_over_one_hour")
    if span is None or span < 604800000:
        incomplete.append("less_than_seven_days")
    if state.count < 168:
        incomplete.append("less_than_168_snapshots")
    if state.gaps:
        review.append("sequence_gap")
    if state.rejected:
        review.append("rejected_snapshot")
    if state.reasons["reconfigure"] or state.reasons["disable"]:
        review.append("metrics_transition")
    values = {key: item["counter_deltas"]["meta." + key] for key in DELIVERY}
    for key, value in values.items():
        if value is None:
            incomplete.append("unknown_" + key)
        elif key in ("format_drops", "scheduler_failures") and value:
            failed.append(key)
        elif key == "logger_errors" and value:
            review.append(key)
    missed = values["missed_intervals"]
    if expected is not None and missed is not None:
        if missed * 100 > expected:
            failed.append("missed_over_one_percent")
        # Timestamps can straddle a tick by milliseconds. Do not credit an
        # extra startup, shutdown or reconfiguration as a periodic tick.
        if abs(state.periodic_pairs + missed - expected) > 1:
            review.append("check_cadence")
    verdict = "FAIL" if failed else "INCOMPLETE" if incomplete else "REVIEW" if review else "PASS"
    return {"verdict": verdict, "reasons": failed + incomplete + review, "cadence_seconds": cadence, "expected_ticks": expected,
            "intervals": state.pairs, "periodic_intervals": state.periodic_pairs, "unscoped_reload_notices": state.reloads,
            "boundary_examples": state.boundaries, **values}


class RefreshSample:
    """Retain only the fields needed for a sliding window and an episode baseline."""

    def __init__(self, batch):
        row = batch.rows[("capacity", "supervisor")]
        self.seq = batch.sequence
        self.time = batch.time
        self.uptime_ms = batch.rows[("meta",)]["uptime_ms"]
        self.pending = row.get("refresh_pending_current")
        self.entries = row.get("refresh_entries_current")
        self.interests = row.get("interests_refresh_current")
        self.backoff = row.get("refresh_backoff_current")
        self.transient = row.get("refresh_transient_current")
        self.completed = row.get("refresh_completed_total")
        self.failed = row.get("refresh_failed_total")

    def valid(self):
        return all(value is not None and value < MAX_U64 for value in (self.uptime_ms, self.pending, self.completed, self.failed))

    def follows(self, old):
        return self.seq == old.seq + 1 and self.uptime_ms > old.uptime_ms and self.completed >= old.completed and self.failed >= old.failed


def backlog_state(first, middle, last):
    if not last.pending:
        return "clear"
    least = min(first.pending, middle.pending, last.pending)
    reduction = first.pending - last.pending
    completed = last.completed - first.completed
    if least and not completed and reduction <= 0:
        return "stalled"
    if 4 * reduction > completed:
        return "draining"
    # Small queues can line up with the sampling period. The burst size is
    # a heuristic only for persistent pressure, never for zero progress.
    return "persistent" if least > 8 else "observed"


def backlog_span(state, first, last):
    return {"state": state, "first_seq": first.seq, "first_time": first.time, "last_seq": last.seq, "last_time": last.time,
            "span_seconds": (last.uptime_ms - first.uptime_ms) / 1000, "pending_change": last.pending - first.pending,
            "completed": last.completed - first.completed, "failed": last.failed - first.failed,
            "backoff_change": last.backoff - first.backoff if first.backoff is not None and last.backoff is not None else None}


class RefreshBacklog:
    severity = ("unknown", "clear", "draining", "observed", "persistent", "stalled")

    def __init__(self):
        self.available = False
        self.samples = []
        self.last = self.peak = self.start = None
        self.latest = self.longest = None
        self.state = self.worst = "unknown"
        self.episodes = Counter()

    def observe(self, batch, boundary=False):
        row = batch.rows[("capacity", "supervisor")]
        self.available |= any(key in row for key in REFRESH_FIELDS)
        if batch.rows[("meta",)]["reason"] != "periodic":
            # Preserve the last periodic observation across shutdown cleanup.
            self.samples.clear()
            self.start = None
            return
        sample = self.last = RefreshSample(batch)
        if sample.pending is not None and sample.pending < MAX_U64:
            self.peak = max(self.peak or 0, sample.pending)
        valid = sample.valid()
        if boundary or not valid or (self.samples and not sample.follows(self.samples[-1])):
            self.samples.clear()
        if valid:
            self.samples = self.samples[-2:] + [sample]
        if len(self.samples) < 3:
            self.state = "unknown"
            self.latest = self.start = None
            return

        state = backlog_state(*self.samples)
        self.latest = backlog_span(state, self.samples[0], sample)
        if state in ("persistent", "stalled"):
            if state != self.state or self.start is None:
                self.episodes[state] += 1
                self.start = self.samples[0]
            # Consecutive triples overlap. Measure the union from its original
            # first sample instead of adding the same interval twice.
            episode = backlog_span(state, self.start, sample)
            if self.longest is None or episode["span_seconds"] > self.longest["span_seconds"]:
                self.longest = episode
        else:
            self.start = None
        self.state = state
        if self.severity.index(state) > self.severity.index(self.worst):
            self.worst = state

    def result(self, item):
        deltas, span = item["counter_deltas"], item["span_seconds"]
        completed, failed = (deltas.get("capacity/supervisor." + key) for key in REFRESH_COUNTERS)
        last = self.last if self.available else None
        return {"available": self.available, "state": self.state if self.available else None, "worst_state": self.worst if self.available else None,
                "last_seq": last.seq if last else None, "last_time": last.time if last else None, "peak_pending": self.peak,
                "entries": last.entries if last else None, "interests": last.interests if last else None, "pending": last.pending if last else None,
                "backoff": last.backoff if last else None, "transient": last.transient if last else None, "completed": completed, "failed": failed,
                "completed_per_second": completed / span if completed is not None and span and span > 0 else None,
                "persistent_episodes": self.episodes["persistent"] if self.worst != "unknown" else None,
                "stalled_episodes": self.episodes["stalled"] if self.worst != "unknown" else None,
                "latest_window": self.latest, "longest_episode": self.longest}


def backlog_columns(summary):
    details = ("latest_window", "longest_episode")
    columns = {"backlog_" + key: value for key, value in summary.items() if key not in details}
    for group in details:
        episode = summary[group] or {}
        for key in ("state", "first_seq", "first_time", "last_seq", "last_time", "span_seconds", "pending_change", "completed", "failed", "backoff_change"):
            columns["backlog_" + group + "_" + key] = episode.get(key)
    return columns


def backlog_text(summary):
    if not summary["available"]:
        return ["  DNS refresh backlog: N/A"]

    def fields(source, *keys):
        return " ".join("{}={}".format(key, source[key] if source[key] is not None else "unknown") for key in keys)

    lines = ["  DNS refresh backlog: " + fields(summary, "state", "last_seq", "last_time", "worst_state", "persistent_episodes", "stalled_episodes"),
             "    " + fields(summary, "entries", "interests", "pending", "peak_pending", "backoff") + " transient=" + display(summary["transient"]),
             "    " + fields(summary, "completed", "failed", "completed_per_second")]
    for group in ("latest_window", "longest_episode"):
        if summary[group]:
            lines.append("    " + group + " " + fields(summary[group], *summary[group]))
    return lines


class Diagnostics:
    def __init__(self):
        self.errors = Counter()
        self.warnings = Counter()
        self.examples = []

    def issue(self, code, location, detail="", warning=False):
        (self.warnings if warning else self.errors)[code] += 1
        if len(self.examples) < 30:
            self.examples.append(dict(location, code=code, detail=detail, severity="warning" if warning else "error"))


class Report(Diagnostics):
    def __init__(self, max_instances=1024, interval_sink=None, selection=None, review=False, cadence=None):
        super().__init__()
        self.review = review
        self.cadence = cadence
        self.selection = selection or (Selection() if review else None)
        self.reload_serial = 0
        self.reload_examples = []
        self.interval_sink = interval_sink
        self.max_instances = max_instances
        self.instances = {}
        self.banners = {}
        self.counts = Counter(input_bytes=0, metrics_bytes=0)
        if interval_sink is not None:
            self.counts["intervals"] = 0
        self.helper_events = Counter()
        self.helper_failures = Counter()

    def batch_for(self, name, sequence, location, time):
        state = self.instances.get(name)
        if state is None:
            if len(self.instances) >= self.max_instances:
                raise ValueError("instance limit exceeded; increase --max-instances if intentional")
            pid = int(name.split("-", 1)[0])
            state = self.instances[name] = Instance(name, None, None, startup=self.banners.pop(pid, None))
        if state.batch is not None and sequence < state.batch.sequence:
            if self.selection and self.selection.matches(name, time):
                state.timing.add("out_of_order_sequence")
            self.issue("out_of_order_sequence", location, name)
            return None
        if state.batch is None or sequence != state.batch.sequence:
            self.close_batch(state)
            state.batch = Batch(sequence, location, time, reload_serial=self.reload_serial)
        return state.batch

    def bad_record(self, code, location, message, time):
        self.issue(code, location)
        # A malformed row with a recognizable batch identity must poison that
        # batch, even when its other 48 rows happen to be present.
        identity = re.search(r"(?:^| )instance=([0-9]+-[0-9]+-[0-9]+)(?: |$)", message)
        sequence = re.search(r"(?:^| )seq=([0-9]{1,20})(?: |$)", message)
        if identity and sequence and INSTANCE.fullmatch(identity[1]) and 0 < int(sequence[1]) <= MAX_U64:
            batch = self.batch_for(identity[1], int(sequence[1]), location, time)
            if batch is not None:
                batch.bad = True

    def consume(self, raw, location, byte_count):
        self.counts["input_bytes"] += byte_count
        self.counts["physical_lines"] += 1
        terminated = raw.endswith(b"\n")
        line = raw[:-1] if terminated else raw
        match = PREFIX.fullmatch(line)
        if match is None:
            self.counts["ignored_lines"] += 1
            return
        stamp, level, encoded = match.groups()
        if encoded.startswith(b"metrics schema="):
            self.counts["metrics_bytes"] += byte_count
        elif not encoded.startswith((b"resolver_helper", b"Starting mcrelay ")):
            if self.review and terminated and level == b"INFO" and encoded in RELOADS:
                # These notices carry no instance ID. Anchor them in stream order,
                # before the next snapshot starts, even across a file boundary.
                self.reload_serial += 1
                if len(self.reload_examples) < 30:
                    self.reload_examples.append(dict(location, kind=RELOADS[encoded], timestamp=stamp.decode("ascii", "replace")))
            self.counts["ignored_lines"] += 1
            return
        try:
            message = encoded.decode("ascii")
            time = timestamp(stamp.decode("ascii"))
        except (UnicodeError, ValueError):
            self.bad_record("invalid_prefix_or_encoding", location, encoded.decode("ascii", "replace"), None)
            return
        if byte_count > MAX_RECORD_BYTES or not terminated or len(encoded) > MAX_MESSAGE_BYTES or b"\r" in encoded or b"\0" in encoded:
            self.bad_record("invalid_physical_record", location, message, time)
            return
        if message.startswith("Starting mcrelay "):
            banner = STARTUP.fullmatch(message)
            if level != b"INFO" or banner is None or not 0 < int(banner[2]) <= (1 << 31) - 1:
                self.issue("invalid_startup_version", location)
                return
            self.banners[int(banner[2])] = (banner[1], location)
            if len(self.banners) > self.max_instances:
                raise ValueError("unmatched startup limit exceeded; increase --max-instances if intentional")
            self.counts["startup_version_records"] += 1
            return
        tokens = message.split(" ")
        if any(TOKEN.fullmatch(token) is None for token in tokens[1:]):
            self.bad_record("invalid_tokens", location, message, time)
            return
        items = [token.split("=", 1) for token in tokens[1:]]
        values = dict(items)
        keys = tuple(key for key, value in items)
        if len(items) != len(values):
            self.bad_record("duplicate_keys", location, message, time)
            return
        if tokens[0] == "resolver_helper":
            expected = {
                "degraded": ("status", "slot", "pid", "failure", "streak", "backoff_ms", "suppressed"),
                "recovered": ("status", "slot", "pid", "recovery", "degraded_ms", "suppressed", "last_failure"),
                "event_loss": ("status", "dropped"),
            }.get(values.get("status"))
            named = {"status", "failure", "recovery", "last_failure"}
            valid = keys == expected and numbers(value for key, value in items if key not in named)
            if values.get("status") == "degraded":
                valid = valid and level == b"WARN" and values.get("failure") in {"exit", "io", "protocol", "spawn", "timeout"}
            elif values.get("status") == "recovered":
                valid = valid and level == b"INFO" and values.get("recovery") in {"success_streak", "stable_uptime"}
                valid = valid and values.get("last_failure") in {"exit", "io", "protocol", "spawn", "timeout"}
            else:
                valid = valid and level == b"WARN"
            if not valid:
                self.issue("invalid_helper_event", location)
                return
            self.counts["helper_event_lines"] += 1
            self.helper_events[values["status"]] += 1
            if "failure" in values:
                self.helper_failures[values["failure"]] += 1
            return
        self.counts["metrics_candidate_lines"] += 1
        if values.get("schema") != "1":
            self.issue("unsupported_schema", location)
            return
        if level != b"INFO" or keys[:4] != COMMON:
            self.bad_record("invalid_common_fields", location, message, time)
            return
        candidates = [(identity, dimensions, fields) for identity, dimensions, fields in BY_FAMILY.get(values["family"], ())
                      if all(values.get(key) == value for key, value in dimensions)]
        if len(candidates) != 1:
            self.bad_record("invalid_family_dimensions", location, message, time)
            return
        identity, dimensions, fields = candidates[0]
        baseline = COMMON + tuple(key for key, value in dimensions) + fields
        if keys[:len(baseline)] != baseline:
            self.bad_record("invalid_baseline_order", location, message, time)
            return
        optional = OPTIONAL_FIELDS.get(identity, ())
        known = tuple(key for key in keys[len(baseline):] if key in optional)
        if known != tuple(key for key in optional if key in values):
            self.bad_record("invalid_optional_order", location, message, time)
            return
        fields += known
        if not numbers((values["seq"],)) or int(values["seq"]) == 0 or INSTANCE.fullmatch(values["instance"]) is None:
            self.issue("invalid_instance_or_sequence", location)
            return
        if not numbers(values[key] for key in fields if key != "reason") or (identity == ("meta",) and values["reason"] not in REASONS):
            self.bad_record("invalid_numeric_or_reason", location, message, time)
            return
        row = {key: value if key == "reason" else int(value) for key, value in values.items() if key in fields}
        batch = self.batch_for(values["instance"], int(values["seq"]), location, time)
        if batch is None:
            return
        self.counts["valid_metrics_lines"] += 1
        if identity in batch.rows:
            self.issue("duplicate_row", location, "/".join(identity))
            batch.bad = True
        else:
            batch.rows[identity] = row
            batch.byte_count += byte_count

    def invariant_errors(self, state, batch):
        rows = batch.rows
        meta = rows[("meta",)]
        storage, jobs = rows[("capacity", "storage")], rows[("capacity", "supervisor")]
        checks = {
            "meta_identity": meta["lines"] == 48 and state.name == "{}-{}-{}".format(meta["pid"], meta["started_mono_sec"], meta["started_mono_nsec"])
                             and 0 < meta["pid"] <= (1 << 31) - 1 and meta["started_mono_nsec"] < 1000000000,
            "jobs_state_sum": jobs["jobs_current"] == sum(jobs["jobs_" + key] for key in ("queued", "sending", "dispatched", "retry_wait", "complete")),
            "jobs_priority_sum": jobs["jobs_current"] == jobs["jobs_background"] + jobs["jobs_interactive"],
            "dispatched_sum": jobs["jobs_dispatched"] == sum(rows[("attempt", q)]["jobs_dispatched_current"] for q in ("a", "aaaa", "srv")),
            "complete_sum": jobs["jobs_complete"] == sum(rows[("attempt", q)]["jobs_complete_current"] for q in ("a", "aaaa", "srv")),
            "orphan_subset": jobs["orphaned_dispatched_current"] <= jobs["jobs_dispatched"],
            "assembly_sum": storage["assemblies_nonterminal_current"] == sum(rows[("assembly", q)]["nonterminal_current"] for q in ("a", "aaaa", "srv")),
            "resident_subset": sum(rows[("cache", q)]["resident_" + kind] for q in ("a", "aaaa", "srv", "other")
                                   for kind in ("positive", "nxdomain", "nodata")) <= storage["cache_entries_current"],
        }
        if all(key in jobs for key in REFRESH_GAUGES):
            owned = sum(jobs[key] for key in REFRESH_GAUGES if key != "refresh_entries_current")
            checks["refresh_ownership"] = owned + jobs.get("refresh_transient_current", 0) <= jobs["refresh_entries_current"]
        for mode in ("short", "worker"):
            row = rows[("route", mode)]
            for label in invalid_dial_subsets(rows, mode):
                checks[label] = False
            settled = [v for k, v in row.items() if k.startswith("outcome_")]
            if max(settled + [row["requests_started"], row["pending_current"]]) < MAX_U64:
                checks["route_settlement_" + mode] = row["requests_started"] == sum(settled) + row["pending_current"]
            if all(k in row and row[k] < MAX_U64 for k in RELAY_OUTCOMES + ("relay_samples",)):
                checks["relay_samples_" + mode] = row["relay_samples"] <= sum(row[k] for k in RELAY_OUTCOMES)
            for family in ("ipv4", "ipv6"):
                prefix = "connect_" + family + "_"
                keys = [prefix + k for k in CONNECT_OUTCOMES + ("samples",)]
                if all(k in row and row[k] < MAX_U64 for k in keys):
                    checks[prefix + "samples_" + mode] = row[keys[-1]] <= sum(row[k] for k in keys[:-1])
                timing = rows[("histogram", "route_ms", mode)]
                bounds = [timing[k] for k in CONNECT_BUCKETS[family] if k in timing]
                if prefix + "samples" in row:
                    bounds.append(row[prefix + "samples"])
                checks[prefix + "buckets_" + mode] = bounds == sorted(bounds)
        for identity, row in rows.items():
            if identity[0] == "schedule":
                subset = REFRESH_SUBSETS[identity[1]]
                for key in REFRESH_SCHEDULE:
                    if key in row:
                        checks["/".join(identity) + "." + key] = row[key] <= row[subset[key]] if key in subset else row[key] == 0
            if identity[0] == "histogram" and all(row[k] < MAX_U64 for k in ROWS[identity][1]):
                buckets = [value for key, value in row.items() if key.startswith("le_")]
                checks["histogram/" + "/".join(identity[1:])] = buckets == sorted(buckets) and row["le_inf"] == row["count"]
        return [key for key, valid in checks.items() if not valid]

    def close_batch(self, state):
        batch = state.batch
        if batch is None:
            return
        if len(batch.rows) != 48:
            self.issue("incomplete_snapshot", batch.location, "{} seq={} rows={}/48".format(state.name, batch.sequence, len(batch.rows)))
            batch.bad = True
        elif tuple(batch.rows) != tuple(ROWS):
            self.issue("invalid_row_order", batch.location, state.name)
            batch.bad = True
        else:
            for check in self.invariant_errors(state, batch):
                self.issue("invariant_violation", batch.location, check)
                batch.bad = True
        if self.selection and (not self.selection.instance or self.selection.instance == state.name) and not batch.time and (self.selection.since or self.selection.until):
            state.timing.add("missing_time")
            self.issue("missing_window_time", batch.location, state.name, warning=True)
        selected = self.selection is None or self.selection.matches(state.name, batch.time)
        if batch.bad:
            self.counts["rejected_snapshots"] += 1
            if selected:
                state.rejected += 1
            return

        prior = state.previous
        if prior is None:
            if batch.sequence == 1 and batch.rows[("meta",)]["reason"] == "startup" and state.startup is not None:
                state.version, state.version_source = state.startup
            state.startup = None
        self.counts["complete_snapshots"] += 1
        adjacent = False
        if prior is not None:
            adjacent = batch.sequence == prior.sequence + 1
            if not adjacent:
                self.issue("sequence_gap", batch.location, "{} missing={}".format(state.name, batch.sequence - prior.sequence - 1))
            elapsed = batch.rows[("meta",)]["uptime_ms"] - prior.rows[("meta",)]["uptime_ms"]
            if elapsed < 0:
                self.issue("uptime_decreased", batch.location, state.name)
                adjacent = False
            if self.selection and (selected or prior is state.last) and batch.time and prior.time and datetime.fromisoformat(batch.time) < datetime.fromisoformat(prior.time):
                state.timing.add("clock_reversed")
                self.issue("window_clock_reversed", batch.location, state.name, warning=True)
        unknown = self.validate_deltas(batch, prior)
        state.previous = batch
        if not selected:
            return

        # The first selected snapshot is a new baseline. Validation of the preceding
        # pair belongs to the input diagnostics, not the selected deltas.
        if state.last is None:
            unknown = {"/".join(identity) + "." + key for identity, row in batch.rows.items() for key, value in row.items() if value == MAX_U64 and counter(identity, key)}
        elif state.last is not prior:
            state.timing.add("disjoint_window")
            self.issue("disjoint_window", batch.location, state.name, warning=True)
        else:
            state.gaps += batch.sequence - prior.sequence - 1
            if elapsed < 0:
                state.timing.add("uptime_decreased")
            elif batch.rows[("meta",)]["reason"] == "periodic":
                state.interval_min = elapsed if state.interval_min is None else min(state.interval_min, elapsed)
                state.interval_max = elapsed if state.interval_max is None else max(state.interval_max, elapsed)
            if self.interval_sink is not None and adjacent:
                self.interval_sink(snapshot_window(state, prior, batch, unknown, interval=True))
                self.counts["intervals"] += 1
        if self.review:
            self.observe_review(state, batch, adjacent and state.last is prior and prior is not None)
        state.snapshot_bytes += batch.byte_count
        for identity, row in batch.rows.items():
            for key, value in row.items():
                if isinstance(value, int):
                    label = "/".join(identity) + "." + key
                    state.peaks[label] = max(state.peaks.get(label, value), value)
        state.unknown.update(unknown)
        state.first = state.first or batch
        state.last = batch
        state.count += 1
        state.reasons[batch.rows[("meta",)]["reason"]] += 1

    def observe_review(self, state, batch, adjacent):
        reason = batch.rows[("meta",)]["reason"]
        if batch.time is None:
            state.timing.add("missing_time")
        if reason == "startup" and (state.last or batch.sequence != 1):
            state.timing.add("unexpected_startup")
        if state.last and state.last.rows[("meta",)]["reason"] == "shutdown":
            state.timing.add("after_shutdown")
        if adjacent:
            state.pairs += 1
            if reason == "periodic":
                state.periodic_pairs += 1
        reloads = batch.reload_serial - state.last.reload_serial if state.last else 0
        state.reloads += reloads
        if state.backlog is None:
            state.backlog = RefreshBacklog()
        state.backlog.observe(batch, boundary=bool(reloads) or not adjacent)
        if len(state.boundaries) < 30 and (reloads or reason != "periodic" or (state.last and not adjacent)):
            state.boundaries.append({"previous_seq": state.last.sequence if state.last else None, "seq": batch.sequence,
                                     "time": batch.time, "reason": reason, "reload_notices": reloads})

    def validate_deltas(self, batch, prior):
        unknown = set()
        for identity, row in batch.rows.items():
            previous = prior.rows[identity] if prior is not None else {}
            if prior is not None:
                for key in OPTIONAL_FIELDS.get(identity, ()):
                    if (key in previous) != (key in row):
                        unknown.add("/".join(identity) + "." + key)
            for key, value in row.items():
                if not isinstance(value, int):
                    continue
                label = "/".join(identity) + "." + key
                if counter(identity, key) and value == MAX_U64:
                    if previous.get(key) != MAX_U64:
                        self.issue("counter_saturated", batch.location, label, warning=True)
                    unknown.add(label)
                if key in previous and (counter(identity, key) or key.endswith("_high_water")) and value < previous[key]:
                    self.issue("counter_decreased", batch.location, label)
                    unknown.add(label)
                if prior is not None and capacity_limit(identity, key) and value != prior.rows[identity][key]:
                    self.issue("limit_changed", batch.location, label)
            if identity[0] == "schedule" and prior is not None:
                for key, total in REFRESH_SUBSETS[identity[1]].items():
                    if key in row and key in previous and max(row[total], previous[total]) < MAX_U64 and row[key] - previous[key] > row[total] - previous[total]:
                        label = "/".join(identity) + "." + key
                        self.issue("invalid_refresh_delta", batch.location, label)
                        unknown.add(label)
            if identity[0] == "histogram" and prior is not None:
                old = prior.rows[identity]
                if all(max(row[k], old[k]) < MAX_U64 for k in ROWS[identity][1]):
                    buckets = [value - old[key] for key, value in row.items() if key.startswith("le_")]
                    if buckets != sorted(buckets):
                        self.issue("invalid_histogram_delta", batch.location, "/".join(identity))
                        unknown.update("/".join(identity) + "." + key for key in ROWS[identity][1])
                if identity[1] == "route_ms":
                    route = ("route", identity[2])
                    for family, keys in CONNECT_BUCKETS.items():
                        common = [k for k in keys if k in row and k in old and max(row[k], old[k]) < MAX_U64]
                        deltas = [row[k] - old[k] for k in common]
                        samples = "connect_" + family + "_samples"
                        current_samples, old_samples = batch.rows[route].get(samples), prior.rows[route].get(samples)
                        if current_samples is not None and old_samples is not None and max(current_samples, old_samples) < MAX_U64:
                            deltas.append(current_samples - old_samples)
                        if deltas != sorted(deltas):
                            self.issue("invalid_connect_bucket_delta", batch.location, "/".join(identity) + "/" + family)
                            unknown.update("/".join(identity) + "." + k for k in keys)
                            unknown.update("/".join(route) + ".connect_" + family + "_" + k for k in ("samples", "sum_us"))
        # A sequence gap breaks interval output, but cumulative counters
        # must still respect subset constraints across the gap.
        if prior is not None:
            for mode in ("short", "worker"):
                for label in dict.fromkeys(invalid_dial_subsets(batch.rows, mode, prior.rows)):
                    self.issue("invalid_dial_delta", batch.location, label)
                    unknown.add(label)
        return unknown

    def result(self):
        for state in self.instances.values():
            self.close_batch(state)
            state.batch = None
        if not self.counts["complete_snapshots"]:
            self.issue("no_complete_snapshots", {})
        instances, aggregate = [], {}
        for state in self.instances.values():
            if state.first is None:
                continue
            if self.selection and state.timing.intersection(("disjoint_window", "uptime_decreased")):
                state.unknown.update("/".join(identity) + "." + key for identity, row in state.last.rows.items() for key in row if counter(identity, key))
            item = snapshot_window(state, state.first, state.last, state.unknown)
            if self.selection:
                if state.timing.intersection(("disjoint_window", "uptime_decreased")):
                    item["span_seconds"] = None
                item["timing_issues"] = sorted(state.timing)
                item["rejected_snapshots"] = state.rejected
            if self.review:
                item["delivery"] = delivery_review(item, state, self.cadence)
                item["backlog"] = state.backlog.result(item)
                item["unavailable_counters"] = {label: "unknown" if label in state.peaks else "absent" for label, value in item["counter_deltas"].items() if value is None}
            for label, delta in item["counter_deltas"].items():
                aggregate[label] = None if delta is None or aggregate.get(label, 0) is None else aggregate.get(label, 0) + delta
            instances.append(item)
        selection = {}
        if self.selection:
            if not instances and self.counts["complete_snapshots"]:
                self.issue("no_matching_snapshots", {})
            selection = {"selection": {**self.selection.bounds(), "complete_snapshots": sum(item["complete_snapshots"] for item in instances)}}
        if self.review:
            selection.update(mode="review", review_schema=1, reload_notices=self.reload_serial, reload_examples=self.reload_examples)
        input_bytes = self.counts["input_bytes"]
        return {**selection, "report_schema": 1, "ok": not self.errors, "counts": dict(self.counts), "errors": dict(self.errors), "warnings": dict(self.warnings),
                "metrics_byte_percent": 100 * self.counts["metrics_bytes"] / input_bytes if input_bytes else None,
                "issue_examples": self.examples, "helper_events": dict(self.helper_events), "helper_failure_events": dict(self.helper_failures),
                "instances": instances, "aggregate_counter_deltas": aggregate,
                "notes": ["Counter deltas use the first complete snapshot of each instance as baseline; incomplete snapshots are excluded.",
                          "Lifetime high-water marks are not interval peaks; accounted bytes are not RSS.",
                          "Histogram percentiles are inclusive bucket upper bounds; null also represents an unbounded or unavailable result.",
                          "Versions require a matching startup record and an initial complete startup snapshot; later snapshots alone do not establish identity.",
                          "Route ready is not end-to-end connection success. Resource-cost acceptance requires separate measurements."]}


@dataclass
class SessionEvent:
    time: object
    status: str
    fields: dict
    location: dict = field(compare=False)


@dataclass
class Session:
    pid: int
    kind: object = None
    events: dict = field(default_factory=dict)
    conflicting: bool = False


def session_destination_fields(destination, status, split):
    unresolved = status == "reject_dstnoresolve"
    if unresolved and destination == ("" if split else ":0"):
        return {}
    match = (WORKER_DST if split else LEGACY_DST).fullmatch(destination)
    if match is None or not match["dst"]:
        return None
    # The older report did not export the historical combined endpoint.
    if not split:
        return {}
    port = match["dst_port"]
    if ((not unresolved and (port is None or match["dst_family"] is None)) or (port is not None and int(port) > 65535)
            or (match["dst_ip"] is not None and match["dst_family"] is None)):
        return None
    candidates = match["dst_candidates"]
    if candidates and candidates.endswith("_only") and candidates != match["dst_family"] + "_only":
        return None
    fields = match.groupdict()
    fields["dst_port"] = int(port) if port is not None else None
    if fields["attempts"] is not None:
        if unresolved or int(fields["connect_ms"]) > MAX_U64:
            return None
        fields["attempts"] = int(fields["attempts"])
        fields["connect_ms"] = int(fields["connect_ms"])
        if fields["srv_targets"] is not None:
            fields["srv_targets"] = int(fields["srv_targets"])
        targets = fields["srv_targets"] or 1
        if not targets <= fields["attempts"] <= min(128, 4 * targets):
            return None
    if not unresolved and fields["dst_ip"] is None:
        literal = fields["dst"]
        if literal.startswith("[") and literal.endswith("]"):
            literal = literal[1:-1]
        try:
            ipaddress.ip_address(literal)
        except ValueError:
            pass
        else:
            fields["dst_ip"] = literal
    return fields


def session_setup_fields(setup, status, split):
    destination_fields = {}
    if status in WORKER_ROUTE_STATUSES or status == "reject_rewritefailed":
        route, has_dst, destination = setup.rpartition(", dst: ")
        if has_dst:
            destination_fields = session_destination_fields(destination, status, split)
            if destination_fields is None:
                return None
            setup = route
        elif not (split and status == "reject_dstnoresolve"):
            return None
    match = re.fullmatch(WORKER_LOG_FIELDS[status][0], setup)
    if match is None:
        return None
    fields = match.groupdict()
    if status in WORKER_ROUTE_STATUSES and ", dst: " in fields["vhost"]:
        # Route values are escaped for display, but commas do not delimit them unambiguously.
        fields["vhost"] = None
    fields.update(destination_fields)
    return fields


def parse_worker_record(setup, identity, status, suffix, split):
    match = WORKER_IDENTITY.fullmatch(identity)
    if match is None or not 0 < int(match[1]) < (1 << 31) or (match[3] and int(match[3]) > MAX_U64):
        raise ValueError("invalid_worker_identity")
    if status not in WORKER_LOG_FIELDS:
        raise ValueError("invalid_session_status")
    fields = session_setup_fields(setup, status, split)
    end = re.fullmatch(WORKER_LOG_FIELDS[status][1], suffix)
    if fields is None or end is None:
        raise ValueError("invalid_session_fields")
    fields.update(end.groupdict())
    error_keys = ("errno", "side", "operation", "read_eof", "pending_bytes")
    if fields.get("reason") != "error" and any(fields.get(key) is not None for key in error_keys):
        raise ValueError("invalid_session_fields")
    if fields.get("read_eof") is not None:
        fields["read_eof"] = fields["read_eof"] == "true"
    if fields.get("pending_bytes") is not None:
        fields["pending_bytes"] = int(fields["pending_bytes"])
    for key, limit in RELAY_LIMITS.items():
        if fields.get(key) is not None:
            fields[key] = int(fields[key])
            if fields[key] > limit:
                raise ValueError("invalid_session_fields")
    if fields.get("exit_code") is not None:
        fields["exit_code"] = int(fields["exit_code"])
        if fields["exit_code"] > 255:
            raise ValueError("invalid_session_fields")
    return int(match[1]), match[2], status, fields


def parse_session(details, split):
    record = error = None
    boundary = len(details)
    # Field values can contain the text of a delimiter. Match the adjacent worker
    # and status fields and require the setup and ending fields to fit that status.
    for match in WORKER_BOUNDARY.finditer(details):
        try:
            candidate = parse_worker_record(details[:match.start()], match[1], match[2], details[match.end():], split)
        except ValueError as invalid:
            if error is None:
                error = str(invalid)
            continue
        if record is not None:
            raise ValueError("ambiguous_session_record")
        record = candidate
        boundary = match.start()
    # In an earlier log format, the remaining text after the username label is
    # also client data. A candidate within it cannot establish a worker identity.
    for match in LEGACY_LOGIN_BOUNDARY.finditer(details, 0, boundary):
        if session_setup_fields(details[:match.start()], match[1], split) is not None:
            if record is not None:
                raise ValueError("ambiguous_session_record")
            return None
    if record is None and error is not None:
        raise ValueError(error)
    return record


def valid_session_level(level, status, fields):
    if status == "worker_exit" and fields.get("signal") in ("SIGINT", "SIGTERM", "2", "15"):
        return level in (b"INFO", b"WARN")
    informational = status == "accept" or (status == "disconnect" and fields["reason"] != "error") or (status == "worker_exit" and fields.get("exit_code") == 0)
    return level == (b"INFO" if informational else b"WARN")


def record_session_relay(counts, row):
    if row["relay_ms"] is not None:
        counts["relay_samples"] += 1
        counts["relay_sum_ms"] += row["relay_ms"]
    if row["bytes_to_client"] is not None:
        counts["byte_samples"] += 1
        counts["bytes_to_client"] += row["bytes_to_client"]
        counts["bytes_to_upstream"] += row["bytes_to_upstream"]


def session_relay_totals(counts):
    return {"relay_samples": counts["relay_samples"], "relay_sum_ms": counts.get("relay_sum_ms"), "byte_samples": counts["byte_samples"],
            "bytes_to_client": counts.get("bytes_to_client"), "bytes_to_upstream": counts.get("bytes_to_upstream")}


class SessionReport(Diagnostics):
    def __init__(self, max_sessions, by_backend=False):
        super().__init__()
        self.by_backend = by_backend
        self.max_sessions = max_sessions
        self.sessions = {}
        self.counts = Counter(input_bytes=0, physical_lines=0, ignored_lines=0, session_lines=0, session_bytes=0, unkeyed_lines=0, ambiguous_lines=0, duplicate_lines=0,
                              conflicting_sessions=0, sessions=0, paired=0, accept_only=0, end_only=0)

    def consume(self, raw, location, byte_count):
        self.counts["input_bytes"] += byte_count
        self.counts["physical_lines"] += 1
        terminated = raw.endswith(b"\n")
        prefix = PREFIX.fullmatch(raw[:-1] if terminated else raw) if b", worker_pid: " in raw else None
        source = ACCESS_SOURCE.match(prefix[3]) if prefix else None
        if source is None or not prefix[3].startswith(WORKER_ACCESS_PREFIX, source.end()):
            self.counts["ignored_lines"] += 1
            return
        if not terminated or byte_count > MAX_RECORD_BYTES or re.search(rb"[^ -~]", prefix[3]):
            self.issue("invalid_physical_record", location)
            return
        try:
            record = parse_session(prefix[3][source.end():].decode("ascii"), source["src_family"] is not None)
        except ValueError as error:
            ambiguous = str(error) == "ambiguous_session_record"
            if ambiguous:
                self.counts["ambiguous_lines"] += 1
            self.issue(str(error), location, warning=ambiguous)
            return
        if record is None:
            self.counts["ignored_lines"] += 1
            return
        try:
            time = timestamp(prefix[1].decode("ascii"))
        except (UnicodeError, ValueError):
            self.issue("invalid_prefix_or_encoding", location)
            return
        pid, session_id, status, fields = record
        for key, value in source.groupdict().items():
            if value is not None:
                fields[key] = value.decode("ascii")
        if not valid_session_level(prefix[2], status, fields):
            self.issue("invalid_session_level", location)
            return
        self.counts["session_lines"] += 1
        self.counts["session_bytes"] += byte_count
        if session_id is None:
            self.counts["unkeyed_lines"] += 1
            return
        session = self.sessions.get(session_id)
        if session is None:
            if len(self.sessions) >= self.max_sessions:
                raise ValueError("session limit exceeded; increase --max-sessions if intentional")
            session = self.sessions[session_id] = Session(pid)
        if session.conflicting:
            return
        kind = fields.get("type")
        key = status if status in ("accept", "worker_exit") else "terminal"
        old = session.events.get(key)
        event = SessionEvent(time, status, fields, location)
        if session.pid != pid or (kind and session.kind and session.kind != kind) or (old is not None and old != event):
            self.issue("conflicting_session_records", location, session_id)
            session.conflicting = True
            self.counts["conflicting_sessions"] += 1
        elif old is not None:
            self.counts["duplicate_lines"] += 1
        else:
            session.kind = session.kind or kind
            session.events[key] = event

    def session_row(self, session_id, session):
        accepted = session.events.get("accept")
        worker_exit = session.events.get("worker_exit")
        terminal = session.events.get("terminal") or worker_exit
        coverage = "paired" if accepted and terminal else "accept_only" if accepted else "end_only"
        duration = None
        if accepted and terminal and terminal.status == "disconnect" and accepted.time and terminal.time:
            seconds = int((datetime.fromisoformat(terminal.time) - datetime.fromisoformat(accepted.time)).total_seconds())
            if seconds < 0:
                self.issue("session_clock_reversed", terminal.location, session_id, warning=True)
            else:
                duration = seconds
        vhost = accepted.fields.get("vhost") if accepted else None
        if vhost is None and terminal:
            vhost = terminal.fields.get("vhost")
        exit_fields = worker_exit.fields if worker_exit else {}
        end_fields = terminal.fields if terminal else {}
        accepted_fields = accepted.fields if accepted else {}
        connection_fields = {**end_fields, **accepted_fields}
        return {"session": session_id, "worker_pid": session.pid, "type": session.kind, "vhost": vhost, "coverage": coverage,
                "accept_time": accepted.time if accepted else None, "end_time": terminal.time if terminal else None, "duration_seconds": duration,
                "end_status": terminal.status if terminal else None, "end_reason": terminal.fields.get("reason") if terminal else None,
                "errno": terminal.fields.get("errno") if terminal else None, "worker_exit_time": worker_exit.time if worker_exit else None,
                "worker_signal": exit_fields.get("signal"), "worker_exit_code": exit_fields.get("exit_code"), "worker_exit_reason": exit_fields.get("reason"),
                **{key: connection_fields.get(key) for key in ("src_family", "peer_family", "dst", "dst_port", "dst_ip", "dst_family", "dst_candidates", "attempts", "connect_ms", "srv_targets")},
                **{key: end_fields.get(key) for key in ("side", "operation", "read_eof", "pending_bytes", *RELAY_LIMITS)}}

    def result(self):
        rows = [self.session_row(session_id, session) for session_id, session in self.sessions.items() if not session.conflicting]
        if not rows:
            self.issue("no_sessions", {})
        end_statuses, disconnect_reasons = Counter(), Counter()
        groups = {"type": {}}
        if not self.by_backend:
            groups["vhost"] = {}
        destinations = {}
        durations = []
        relay = Counter()
        for row in rows:
            record_session_relay(relay, row)
            coverage = row["coverage"]
            self.counts[coverage] += 1
            if row["end_status"]:
                end_statuses[row["end_status"]] += 1
            if row["end_status"] == "disconnect":
                disconnect_reasons[row["end_reason"]] += 1
            outcome = "accept" if coverage != "end_only" else row["end_status"]
            if row["dst_candidates"] is not None and outcome in ("accept", "reject_dstnoconnect"):
                key = row["dst_candidates"], row["dst_family"]
                destinations.setdefault(key, {"accept": 0, "reject_dstnoconnect": 0})[outcome] += 1
            for name, group in groups.items():
                group.setdefault(row[name], Counter(paired=0, accept_only=0, end_only=0))[coverage] += 1
            if row["duration_seconds"] is not None:
                durations.append(row["duration_seconds"])
        self.counts["sessions"] = len(rows)
        if self.by_backend:
            details = {"by_backend": list(backend_groups(rows))}
        else:
            details = {"by_vhost": [{"vhost": key, **counts} for key, counts in groups["vhost"].items()], "sessions": rows}
        return {"report_schema": 1, "mode": "sessions", "ok": not self.errors, "counts": dict(self.counts),
                "errors": dict(self.errors), "warnings": dict(self.warnings), "issue_examples": self.examples,
                "end_statuses": dict(end_statuses), "disconnect_reasons": dict(disconnect_reasons), "relay": session_relay_totals(relay),
                "duration_seconds": {"samples": len(durations), "min": min(durations, default=None),
                                     "mean": sum(durations) / len(durations) if durations else None, "max": max(durations, default=None)},
                "by_destination_family": [{"dst_candidates": candidates, "dst_family": family, **counts} for (candidates, family), counts in sorted(destinations.items())],
                "by_type": [{"type": key, **counts} for key, counts in groups["type"].items()], **details}


def backend_groups(sessions):
    groups = {}
    for row in sessions:
        endpoint = (row["dst"], row["dst_port"]) if row["dst"] and row["dst"] != "[REDACTED]" else (None, None)
        counts = groups.setdefault(endpoint, Counter())
        record_session_relay(counts, row)
        counts[row["coverage"]] += 1
        end = row["end_status"] or ""
        counts["rejected"] += end.startswith("reject_")
        # A post-connect rejection can survive log-level filtering of INFO accept.
        connected = row["coverage"] != "end_only" or end in ("disconnect", "reject_seedoverflow", "reject_rewritefailed")
        if connected:
            counts[row["dst_family"] or "family_unknown"] += 1
        if row["attempts"] is not None:
            counts["attempts_reported"] += 1
            counts["multi_attempt"] += row["attempts"] >= 2
        if row["srv_targets"] is not None:
            counts["srv_targets_reported"] += 1
            counts["srv_failover_ok"] += connected and row["srv_targets"] >= 2

    for (dst, port), counts in groups.items():
        accepted = counts["paired"] + counts["accept_only"]
        families = counts["ipv4"] + counts["ipv6"]
        yield {"dst": dst, "dst_port": port, "sessions": accepted + counts["end_only"], "accepted": accepted,
               "paired": counts["paired"], "accept_only": counts["accept_only"], "end_only": counts["end_only"], "rejected": counts["rejected"],
               "connected": families + counts["family_unknown"], "ipv4": counts["ipv4"] if families else None, "ipv6": counts["ipv6"] if families else None,
               "family_unknown": counts["family_unknown"], "attempts_reported": counts["attempts_reported"], "multi_attempt": counts.get("multi_attempt"),
               "srv_targets_reported": counts["srv_targets_reported"], "srv_failover_ok": counts.get("srv_failover_ok"), **session_relay_totals(counts)}


def expand_inputs(paths, log_name):
    expanded = []
    pattern = re.compile(re.escape(log_name) + r"(?:\.([0-9]+))?(?:\.gz)?$")
    for name in paths:
        if name != "-" and Path(name).is_dir():
            matches = [path for path in Path(name).iterdir() if path.is_file() and pattern.fullmatch(path.name)]
            if not matches:
                raise ValueError("no {} rotations found in {}".format(log_name, name))
            matches.sort(key=lambda path: -int(pattern.fullmatch(path.name)[1] or 0))
            expanded.extend(str(path) for path in matches)
        else:
            expanded.append(name)
    # Sort each recognized logrotate family in its first input position.
    # Gaps in rotation file numbers say nothing about metrics completeness.
    groups = []
    for name in expanded:
        configured = pattern.fullmatch(Path(name).name) if name != "-" else None
        match = re.fullmatch(r"(.+\.log)(?:\.([0-9]+))?(?:\.gz)?", Path(name).name) if name != "-" else None
        base, rotation = (log_name, int(configured[1] or 0)) if configured else (match[1], int(match[2] or 0)) if match else (None, 0)
        key = (str(Path(name).parent.resolve()), base) if base is not None else (name, None)
        if not groups or groups[-1][0] != key:
            groups.append((key, []))
        groups[-1][1].append((rotation, name))
    return [name for key, group in groups for index, name in sorted(group, key=lambda item: -item[0])]


class PrefixReader(io.RawIOBase):
    """Replay the bounded detection prefix without owning the underlying input."""

    def __init__(self, raw, prefix):
        super().__init__()
        self.raw = raw
        self.prefix = prefix

    def readable(self):
        return True

    def readinto(self, target):
        if self.prefix:
            size = min(len(target), len(self.prefix))
            target[:size], self.prefix = self.prefix[:size], self.prefix[size:]
            return size
        data = self.raw.read(len(target))
        if data is None:
            return None
        target[:len(data)] = data
        return len(data)


def read_inputs(paths, report):
    for name in paths:
        with ExitStack() as inputs:
            raw = sys.stdin.buffer if name == "-" else inputs.enter_context(open(name, "rb"))
            prefix = b""
            while len(prefix) < 2:
                part = raw.read(2 - len(prefix))
                if not part:
                    break
                prefix += part
            buffered = inputs.enter_context(io.BufferedReader(PrefixReader(raw, prefix)))
            stream = inputs.enter_context(gzip.GzipFile(fileobj=buffered)) if prefix == b"\x1f\x8b" else buffered
            number = 0
            while True:
                line = stream.readline(MAX_RECORD_BYTES + 1)
                if not line:
                    break
                number += 1
                byte_count = len(line)
                if byte_count > MAX_RECORD_BYTES and not line.endswith(b"\n"):
                    while True:
                        tail = stream.readline(MAX_RECORD_BYTES + 1)
                        byte_count += len(tail)
                        if not tail or tail.endswith(b"\n"):
                            break
                report.consume(line, {"input": name, "line": number}, byte_count)


def optional_value(item, identity, key):
    values = item["counter_deltas"] if counter(identity, key) else item["current"]
    return values.get("/".join(identity) + "." + key)


def optional_columns(item):
    return {"{}_{}".format("_".join(identity), key): optional_value(item, identity, key) for identity, fields in OPTIONAL_FIELDS.items() for key in fields}


def compact_rows(report):
    for item in report["instances"]:
        delta = item["counter_deltas"]
        yield {"instance": item["instance"], "version": item["version"], "first_time": item["first"]["time"], "last_time": item["last"]["time"],
               "snapshots": item["complete_snapshots"], "span_seconds": item["span_seconds"], "sequence_gaps": item["sequence_gaps"],
               "accepted_delta": delta["listener.accepted_total"], "worker_spawn_delta": delta["listener.worker_spawn_total"],
               "connections_high_water": item["lifetime_peaks"]["listener.connections_high_water"],
               "workers_high_water": item["lifetime_peaks"]["listener.workers_high_water"],
               "jobs_high_water": item["lifetime_peaks"]["capacity/supervisor.jobs_high_water"],
               "cache_owned_bytes_high_water": item["lifetime_peaks"]["capacity/storage.cache_owned_bytes_high_water"],
               **{key: delta["meta." + key] for key in DELIVERY},
               "complete_snapshot_bytes": item["complete_snapshot_bytes"], "mean_snapshot_bytes": item["mean_snapshot_bytes"],
               "periodic_spacing_min_ms": item["periodic_spacing_ms"]["min"], "periodic_spacing_max_ms": item["periodic_spacing_ms"]["max"],
               **optional_columns(item)}


def review_rows(result):
    for row, item in zip(compact_rows(result), result["instances"]):
        check = item["delivery"]
        yield {**row, "first_seq": item["first"]["seq"], "last_seq": item["last"]["seq"], "rejected_snapshots": item["rejected_snapshots"],
               "delivery": check["verdict"], "delivery_reasons": " ".join(check["reasons"]), "cadence_seconds": check["cadence_seconds"],
               "expected_ticks": check["expected_ticks"], "intervals": check["intervals"], "periodic_intervals": check["periodic_intervals"],
               "unscoped_reload_notices": check["unscoped_reload_notices"], "helper_limit": item["limits"]["capacity/supervisor.helper_limit"],
               **backlog_columns(item["backlog"])}


def display(value):
    return "N/A" if value is None else format(value, ".6g") if isinstance(value, float) else str(value)


def print_review(result):
    window = result["selection"]
    print("Metrics review   {} to {}   {} selected snapshots".format(window["since"] or "start", window["until"] or "end", window["complete_snapshots"]))
    print("Full input: {} validation errors, {} warnings, {} unscoped reload notices".format(sum(result["errors"].values()), sum(result["warnings"].values()), result["reload_notices"]))
    for item in result["instances"]:
        first, last, check = item["first"], item["last"], item["delivery"]
        print("\n{}  build={}  helper slots={}".format(item["instance"], item["version"] or "unknown", item["limits"]["capacity/supervisor.helper_limit"]))
        print("  seq {} to {}  {} to {}  {} s".format(first["seq"], last["seq"], display(first["time"]), display(last["time"]), display(item["span_seconds"])))
        print("  Snapshots: {} complete, {} rejected, {} missing, {} adjacent intervals".format(item["complete_snapshots"], item["rejected_snapshots"], item["sequence_gaps"], check["intervals"]))
        print("  Cadence: {} s, {} expected ticks, {} periodic intervals, spacing {} to {} ms".format(
            display(check["cadence_seconds"]), display(check["expected_ticks"]), check["periodic_intervals"], *map(display, item["periodic_spacing_ms"].values())))
        print("  " + " ".join("{}={}".format(key, display(check[key])) for key in DELIVERY))
        print("  Delivery: {}  {}".format(check["verdict"], " ".join(check["reasons"])))
        for edge in check["boundary_examples"]:
            print("  Boundary at seq {}: {}  unscoped reload notices={}".format(edge["seq"], edge["reason"], edge["reload_notices"]))
        for line in backlog_text(item["backlog"]):
            print(line)
        delta = item["counter_deltas"]
        print("  DNS dispatches: " + " ".join("{}={}".format(q, display(delta["attempt/" + q + ".dispatched"])) for q in ("a", "aaaa", "srv")))
        for mode in ("short", "worker"):
            prefix = "route/" + mode + "."
            fields = ("requests_started", "resolution_waited", "connect_ipv4_ok", "connect_ipv6_ok", "dial_multiple", "dial_fallback_ok")
            print("  {}: ".format(mode) + " ".join("{}={}".format(key, display(delta.get(prefix + key))) for key in fields))
    for issue in result["issue_examples"]:
        print("{}: {}:{} {}".format(issue["severity"], issue.get("input", "-"), issue.get("line", "-"), issue["code"]))
    print("Delivery covers saved snapshots only. Check workload, service resources and log volume separately.")

def interval_csv_row(item):
    first, last, delta = item["first"], item["last"], item["counter_deltas"]
    row = {"instance": item["instance"], "version": item["version"], "first_seq": first["seq"], "last_seq": last["seq"],
           "first_time": first["time"], "last_time": last["time"], "first_reason": first["reason"], "last_reason": last["reason"], "span_seconds": item["span_seconds"],
           "accepted_delta": delta["listener.accepted_total"], "worker_spawn_delta": delta["listener.worker_spawn_total"],
           **{key: delta["meta." + key] for key in DELIVERY}}
    for key in ("cache_entries", "cache_owned_bytes"):
        label = "capacity/storage." + key + "_current"
        row[key + "_current"] = item["current"][label]
        row[key + "_change"] = item["gauge_changes"][label]
    for family in ("attempt", "cache", "route"):
        for identity, _, keys in BY_FAMILY[family]:
            for key in keys:
                if counter(identity, key):
                    row["_".join(identity + (key,))] = delta["/".join(identity) + "." + key]
    for name in ("attempt_ms/a", "attempt_ms/aaaa", "attempt_ms/srv", "route_ms/short", "route_ms/worker"):
        timing = item["histograms"][name]
        prefix = name.replace("/", "_")
        row[prefix + "_count"] = timing["count"]
        row[prefix + "_mean"] = timing["mean"]
        row[prefix + "_p95_upper"] = timing["percentile_upper_bounds"]["p95"]
    row.update(optional_columns(item))
    return row


def interval_text(item, stream):
    def show(value):
        return value if value is not None else "unknown"

    def mean_ms(name):
        mean = item["histograms"][name]["mean"]
        return "unavailable" if mean is None else format(mean, ".3g")

    first, last, delta = item["first"], item["last"], item["counter_deltas"]
    print("{} version={} seq={} -> {}  {} ({}) -> {} ({})  {} s".format(item["instance"], show(item["version"]), first["seq"], last["seq"],
          show(first["time"]), first["reason"], show(last["time"]), last["reason"], item["span_seconds"]), file=stream)
    queries = " ".join("{}={}".format(q, show(delta["attempt/" + q + ".dispatched"])) for q in ("a", "aaaa", "srv"))
    print("  DNS attempts {}  refresh completed={} failed={} pending={} backoff={} transient={}".format(
          queries, show(delta["capacity/supervisor.refresh_completed_total"]), show(delta["capacity/supervisor.refresh_failed_total"]),
          show(item["current"].get("capacity/supervisor.refresh_pending_current")), show(item["current"].get("capacity/supervisor.refresh_backoff_current")),
          display(item["current"].get("capacity/supervisor.refresh_transient_current"))), file=stream)
    print("  SRV mean_attempt_ms={} refresh_started={} refresh_joined={}".format(mean_ms("attempt_ms/srv"),
          show(delta["schedule/background/srv.refresh_started"]), show(delta["schedule/interactive/srv.refresh_joined"])), file=stream)
    print("  Cache entries={} change={:+d}  owned bytes={} change={:+d}  accepted={}".format(
          item["current"]["capacity/storage.cache_entries_current"], item["gauge_changes"]["capacity/storage.cache_entries_current"],
          item["current"]["capacity/storage.cache_owned_bytes_current"], item["gauge_changes"]["capacity/storage.cache_owned_bytes_current"], show(delta["listener.accepted_total"])), file=stream)
    for mode in ("short", "worker"):
        prefix = "route/" + mode + "."
        print("  {} requests={} waited={} mean_route_ms={} connected_ipv4={} connected_ipv6={}".format(
              mode, show(delta[prefix + "requests_started"]), show(delta[prefix + "resolution_waited"]), mean_ms("route_ms/" + mode),
              show(delta[prefix + "connect_ipv4_ok"]), show(delta[prefix + "connect_ipv6_ok"])), file=stream)
        print("    " + " ".join("{}={}".format(key, show(delta["histogram/route_ms/" + mode + "." + key])) for key in FAILOVER_FIELDS), file=stream)


def interval_report(paths, args):
    # An invalid gzip trailer or unreadable later rotation must not leave a partial
    # report on stdout. Spool the selected representation, never the source logs.
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8", newline="") as output:
        writer = None

        def emit(item):
            nonlocal writer
            if args.format == "json":
                if report.counts["intervals"]:
                    output.write(",\n")
                output.write(json.dumps(item, separators=(",", ":")))
            elif args.format == "csv":
                row = interval_csv_row(item)
                if writer is None:
                    writer = csv.DictWriter(output, fieldnames=list(row))
                    writer.writeheader()
                writer.writerow(row)
            else:
                interval_text(item, output)

        report = Report(args.max_instances, emit, args.selection)
        read_inputs(paths, report)
        result = report.result()
        output.seek(0)
        if args.format == "json":
            print("{")
            for key, value in result.items():
                print(json.dumps(key) + ": ", end="")
                json.dump(value, sys.stdout)
                print(",")
            print('"intervals": [')
        elif args.format == "text":
            if args.selection:
                print("Selected snapshots: {} (validation and input counts cover all logs)".format(result["selection"]["complete_snapshots"]))
            print("Intervals: {}  Snapshots: {} complete, {} rejected".format(report.counts["intervals"], report.counts["complete_snapshots"], report.counts["rejected_snapshots"]))
            print("Validation: {} errors, {} warnings".format(sum(report.errors.values()), sum(report.warnings.values())))
            for issue in report.examples:
                print("{}: {}:{} {} {}".format(issue["severity"], issue.get("input", "-"), issue.get("line", "-"), issue["code"], issue["detail"]))
        elif report.errors or report.warnings:
            print("metrics-report: {} validation errors, {} warnings; use --format json for details".format(sum(report.errors.values()), sum(report.warnings.values())), file=sys.stderr)
        shutil.copyfileobj(output, sys.stdout)
        if args.format == "json":
            print("]}")
        return 0 if result["ok"] else 1


def session_csv_rows(result):
    rows = result["by_backend"] if "by_backend" in result else result["sessions"]
    for row in rows:
        escaped = {key: "'" + row[key] for key in ("vhost", "dst", "dst_ip") if row.get(key) is not None and row[key].lstrip().startswith(("=", "+", "-", "@"))}
        yield {**row, **escaped}


def format_session_relay(totals):
    elapsed = "{} ms".format(totals["relay_sum_ms"]) if totals["relay_samples"] else "N/A"
    fields = {key: value if value is not None else "N/A" for key, value in totals.items()}
    return "Relay time={} (n={relay_samples}), bytes to client={bytes_to_client}, bytes to upstream={bytes_to_upstream} (n={byte_samples})".format(elapsed, **fields)


def print_backend_groups(groups):
    print("Long sessions by backend")
    for row in groups:
        label = row["dst"] or "Unknown"
        if row["dst_port"] is not None:
            if ":" in label and not label.startswith("["):
                label = "[" + label + "]"
            label += ":" + str(row["dst_port"])
        fields = {key: value if value is not None else "N/A" for key, value in row.items()}
        print("  {}  sessions={sessions}, accepted={accepted}, paired={paired}, accept-only={accept_only}, end-only={end_only}, rejected={rejected}".format(label, **fields))
        print("    TCP connected={connected} (IPv4={ipv4}, IPv6={ipv6}, unknown={family_unknown}), "
              "multi-attempt={multi_attempt} (n={attempts_reported}), SRV failover OK={srv_failover_ok} (n={srv_targets_reported})".format(**fields))
        print("    " + format_session_relay(row))


def print_session_summary(result):
    counts = result["counts"]
    print("Sessions: {sessions} total, {paired} paired, {accept_only} accept-only, {end_only} end-only".format(**counts))
    print("Session log volume: {session_lines} records, {session_bytes} of {input_bytes} uncompressed input bytes".format(**counts))
    print("Unkeyed records: {unkeyed_lines}; ambiguous records: {ambiguous_lines}; duplicate records: {duplicate_lines}; conflicting sessions: {conflicting_sessions}".format(**counts))
    print("End statuses: {}".format(result["end_statuses"]))
    print("Disconnect reasons: {}".format(result["disconnect_reasons"]))
    stats = result["duration_seconds"]
    if stats["samples"]:
        print("Accept-to-disconnect wall time: {samples} samples, min={min}s, mean={mean:.1f}s, max={max}s".format(**stats))
    else:
        print("Accept-to-disconnect wall time: unavailable")
    print(format_session_relay(result["relay"]))
    if result["by_destination_family"]:
        print("Backend candidates and selected family")
        for row in result["by_destination_family"]:
            print("  {dst_candidates} -> {dst_family}: {accept} accepted, {reject_dstnoconnect} connect failures".format(**row))
    if "by_backend" in result:
        print_backend_groups(result["by_backend"])
    for key, title in (("type", "Request type"), ("vhost", "Virtual host")):
        if result.get("by_" + key):
            print(title)
            for row in result["by_" + key]:
                label = repr(row[key]) if row[key] is not None else "unknown"
                print("  {}: {paired} paired, {accept_only} accept-only, {end_only} end-only".format(label, **row))
    print("Validation: {} errors, {} warnings".format(sum(result["errors"].values()), sum(result["warnings"].values())))
    for issue in result["issue_examples"]:
        print("{}: {}:{} {} {}".format(issue["severity"], issue.get("input", "-"), issue.get("line", "-"), issue["code"], issue["detail"]))


def comparison_values(report):
    """Flatten one review using fixed metrics and their original sample counts."""
    if (not isinstance(report, dict) or report.get("mode") != "review" or any(type(report.get(k)) is not int or report[k] != 1 for k in ("report_schema", "review_schema"))
            or not isinstance(report.get("instances"), list) or len(report["instances"]) != 1):
        raise ValueError("expected a schema-1 review with exactly one instance")
    item = report["instances"][0]
    check, backlog = item["delivery"], item["backlog"]
    if not isinstance(check["reasons"], list) or type(report["ok"]) is not bool or not isinstance(item["unavailable_counters"], dict):
        raise ValueError("invalid review diagnostics")
    if not INSTANCE.fullmatch(item["instance"]) or check["verdict"] not in ("PASS", "FAIL", "REVIEW", "INCOMPLETE"):
        raise ValueError("invalid instance or verdict")
    seconds = item["span_seconds"]
    if seconds is not None and (type(seconds) not in (int, float) or not 0 <= seconds <= MAX_U64 / 1000 or 0 < seconds < 0.001):
        raise ValueError("invalid window duration")
    deltas = item["counter_deltas"]

    def checked_count(value):
        if value is not None and (type(value) is not int or not 0 <= value <= MAX_U64):
            raise ValueError("invalid unsigned count")
        return value

    def count(key):
        return checked_count(deltas[key])

    def per_hour(key):
        total = count(key)
        return total * 3600 / seconds if total is not None and seconds else None

    values = {"build": item["version"], "instance": item["instance"], "first_time": item["first"]["time"], "last_time": item["last"]["time"],
              "delivery": check["verdict"], "delivery_reasons": " ".join(check["reasons"]), "cadence_seconds": check["cadence_seconds"],
              "span_seconds": seconds, "helper_limit": item["limits"]["capacity/supervisor.helper_limit"],
              "accepted_per_hour": per_hour("listener.accepted_total"), "short_per_hour": per_hour("route/short.requests_started"), "worker_per_hour": per_hour("route/worker.requests_started"),
              "sampled_cache_entries_peak": item["sampled_gauge_peaks"]["capacity/storage.cache_entries_current"],
              "input_errors": sum(report["errors"].values()), "input_warnings": sum(report["warnings"].values()),
              "absent_counters": sum(reason == "absent" for reason in item["unavailable_counters"].values()),
              "unknown_counters": sum(reason == "unknown" for reason in item["unavailable_counters"].values()),
              "snapshots": item["complete_snapshots"], "sequence_gaps": item["sequence_gaps"], "accepted": count("listener.accepted_total")}
    for key in DELIVERY:
        values[key] = count("meta." + key)
    for key in ("state", "worst_state", "peak_pending", "persistent_episodes", "stalled_episodes"):
        values["backlog_" + key] = backlog[key]
    values["backlog_transient"] = checked_count(backlog.get("transient"))
    for key in REFRESH_COUNTERS:
        label = "capacity/supervisor." + key
        values[key] = count(label)
        values[key + "_per_hour"] = per_hour(label)

    def timing(name):
        # Verify the exported mean against its population, including missing
        # or invalid bucket deltas. Never carry a mean across zero samples.
        histogram = item["histograms"][name]
        fields = {key: count("histogram/" + name + "." + key) for key in HISTOGRAM_FIELDS[name.split("/")[0]].split()}
        total, samples = fields["sum_us"], fields["count"]
        mean = total / samples / 1000 if samples and None not in fields.values() else None
        if histogram["unit"] != "ms" or histogram["count"] != samples or histogram["mean"] != mean or histogram["sample_errors"] != fields["sample_errors"]:
            raise ValueError("inconsistent latency summary")
        for key in ("count", "sum_us", "sample_errors"):
            values[name + "." + key] = fields[key]
        values[name + ".mean"] = mean

    for qtype in ("a", "aaaa", "srv"):
        attempts = "attempt/" + qtype + ".dispatched"
        values[attempts] = count(attempts)
        values[attempts + "_per_hour"] = per_hour(attempts)
        timing("attempt_ms/" + qtype)
        for priority, fields in REFRESH_SUBSETS.items():
            timing("dispatch_wait_ms/" + priority + "/" + qtype)
            for field in fields:
                label = "schedule/{}/{}.{}".format(priority, qtype, field)
                values[label] = count(label)
    for mode in ("short", "worker"):
        prefix = "route/" + mode + "."
        timing("route_ms/" + mode)
        for key in ("requests_started", "resolution_waited", "outcome_ready", "outcome_timeout", "outcome_unavailable") + DIAL_FIELDS:
            values[prefix + key] = count(prefix + key)
        for key in FAILOVER_FIELDS:
            values[prefix + key] = count("histogram/route_ms/" + mode + "." + key)
        for family in ("ipv4", "ipv6"):
            base = prefix + "connect_" + family + "_"
            for outcome in CONNECT_OUTCOMES + ("samples", "sum_us"):
                values[base + outcome] = count(base + outcome)
            samples, total = values[base + "samples"], values[base + "sum_us"]
            values[base + "mean_ms"] = total / samples / 1000 if samples and total is not None else None
    return values


def read_comparison(path):
    try:
        with ExitStack() as stack:
            stream = sys.stdin if path == "-" else stack.enter_context(open(path, encoding="utf-8"))
            report = json.load(stream)
        values = comparison_values(report)
        for key, value in values.items():
            if value is None:
                continue
            if key in ("build", "instance", "first_time", "last_time", "delivery", "delivery_reasons", "backlog_state", "backlog_worst_state"):
                if not isinstance(value, str) or not value.isprintable():
                    raise ValueError("invalid review label")
            elif type(value) not in (float, int) or not 0 <= value <= MAX_U64 * 3600000:
                raise ValueError("invalid review number")
        return values
    except (AttributeError, IndexError, KeyError, TypeError, OverflowError, RecursionError, ValueError) as error:
        raise ValueError("expected one compatible single-instance review JSON document per input") from error


def compare_reports(args):
    before, after = map(read_comparison, args.logs)
    rows = []
    for key, left in before.items():
        right = after[key]
        change = right - left if isinstance(left, (float, int)) and isinstance(right, (float, int)) else None
        percent = change * 100 / left if change is not None and left else None
        if percent is not None and not math.isfinite(percent):
            raise ValueError("invalid percentage change in comparison")
        rows.append({"metric": key, "before": left, "after": right, "delta": change, "change_pct": percent})
    if args.format == "json":
        json.dump({"mode": "compare", "report_schema": 1, "metrics": rows}, sys.stdout, indent=2, allow_nan=False)
        print()
    elif args.format == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    else:
        print("Metric   Before -> After   (delta, change %)")
        for row in rows:
            print("{}   {} -> {}   ({}, {})".format(*(display(value) for value in row.values())))
        print("Compare exposure and traffic mix before attributing changes to the build.")
    return 0

def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, epilog="Logrotate families are sorted oldest first; other inputs retain their supplied order. Exit: 0 valid report, 1 data errors, 2 usage/input error.")
    parser.add_argument("logs", nargs="+", help="log/gzip files, log directories, or '-' for stdin (plain or gzip)")
    parser.add_argument("--log-name", help="base filename for directory scanning and explicit rotation ordering (default: access.log)")
    parser.add_argument("--format", choices=("text", "json", "csv"), default="text")
    parser.add_argument("--max-instances", type=int, help="bound retained instance/startup state (default: 1024)")
    parser.add_argument("--instance", help="select one complete Metrics instance ID")
    parser.add_argument("--since", type=parse_bound, help="inclusive start timestamp with time zone")
    parser.add_argument("--until", type=parse_bound, help="inclusive end timestamp with time zone")
    mode = parser.add_mutually_exclusive_group()
    parser.add_argument("--cadence", type=int, help="expected Metrics interval in seconds for --review (300 through 86400)")
    mode.add_argument("--compare", action="store_true", help="compare two single-instance review JSON files in before/after order")
    mode.add_argument("--review", action="store_true", help="check seven-day delivery and summarize each selected Metrics window")
    parser.add_argument("--by-backend", action="store_true", help="group --sessions by logged destination and port")
    mode.add_argument("--sessions", action="store_true", help="report LOGIN and TRANSFER worker sessions instead of aggregate Metrics")
    mode.add_argument("--intervals", action="store_true", help="compare consecutive complete Metrics snapshots within each instance")
    parser.add_argument("--max-sessions", type=int, help="bound retained session IDs with --sessions (default: 100000)")
    args = parser.parse_args(argv)
    if args.by_backend and not args.sessions:
        parser.error("--by-backend requires --sessions")
    if args.compare and (len(args.logs) != 2 or any(option is not None for option in (args.instance, args.since, args.until, args.log_name, args.max_instances, args.max_sessions))):
        parser.error("--compare takes two review files and no log options")
    if args.max_sessions is not None and not args.sessions:
        parser.error("--max-sessions requires --sessions")
    if args.max_instances is not None and args.sessions:
        parser.error("--max-instances applies only to Metrics reports")
    if args.log_name is None:
        args.log_name = "access.log"
    if args.max_instances is None:
        args.max_instances = 1024
    if args.max_sessions is None:
        args.max_sessions = 100000
    if args.cadence is not None and (not args.review or not 300 <= args.cadence <= 86400):
        parser.error("--cadence requires --review and an interval of 300 through 86400 seconds")
    args.selection = None
    if args.instance is not None or args.since or args.until:
        if args.sessions:
            parser.error("session reports do not accept Metrics selectors")
        if args.instance is not None and not INSTANCE.fullmatch(args.instance):
            parser.error("--instance requires a full Metrics instance ID")
        if args.since and args.until and args.until < args.since:
            parser.error("--until precedes --since")
        args.selection = Selection(args.instance, args.since, args.until)
    if args.logs.count("-") > 1 or args.max_instances <= 0 or Path(args.log_name).name != args.log_name:
        parser.error("stdin can appear once, --max-instances must be positive, and --log-name must be a basename")
    if args.max_sessions <= 0:
        parser.error("--max-sessions must be positive")
    try:
        if args.compare:
            return compare_reports(args)
        paths = expand_inputs(args.logs, args.log_name)
        if args.intervals:
            return interval_report(paths, args)
        if args.sessions:
            report = SessionReport(args.max_sessions, args.by_backend)
        else:
            report = Report(args.max_instances, selection=args.selection, review=args.review, cadence=args.cadence)
        read_inputs(paths, report)
        result = report.result()
    except BrokenPipeError:
        raise
    except (OSError, EOFError, ValueError, zlib.error) as error:
        print("metrics-report: {}".format(error), file=sys.stderr)
        return 2
    if args.format == "json":
        json.dump(result, sys.stdout, indent=2, ensure_ascii=True)
        print()
    elif args.format == "csv":
        rows = list(session_csv_rows(result) if args.sessions else review_rows(result) if args.review else compact_rows(result))
        if rows:
            writer = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
        if not result["ok"]:
            print("metrics-report: {} validation errors; use --format json for details".format(sum(result["errors"].values())), file=sys.stderr)
        if args.sessions and result["warnings"]:
            print("metrics-report: {} validation warnings; use --format json for details".format(sum(result["warnings"].values())), file=sys.stderr)
    elif args.review:
        print_review(result)
    elif args.sessions:
        print_session_summary(result)
    else:
        if args.selection:
            print("Selected snapshots: {} (validation and input counts cover all logs)".format(result["selection"]["complete_snapshots"]))
        print("Snapshots: {} complete, {} rejected; helper events: {}".format(result["counts"].get("complete_snapshots", 0),
              result["counts"].get("rejected_snapshots", 0), sum(result["helper_events"].values())))
        print("Validation: {} errors, {} warnings".format(sum(result["errors"].values()), sum(result["warnings"].values())))
        share = result["metrics_byte_percent"]
        percent_text = "unavailable" if share is None else "{:.2f}%".format(share)
        print("Metrics log volume: {} of {} uncompressed input bytes ({})".format(result["counts"]["metrics_bytes"], result["counts"]["input_bytes"], percent_text))
        print("Helper observations: {}; failures: {}".format(result["helper_events"], result["helper_failure_events"]))
        for row in compact_rows(result):
            print("\n{}  version={}".format(row["instance"], row["version"] or "unknown"))
            print("  {} -> {}; {} snapshots; {} seconds; {} sequence gaps".format(row["first_time"] or "unknown time", row["last_time"] or "unknown time",
                  row["snapshots"], row["span_seconds"], row["sequence_gaps"]))
            print("  Complete snapshots: {} bytes total, {:.2f} bytes per snapshot".format(row["complete_snapshot_bytes"], row["mean_snapshot_bytes"]))
            if row["periodic_spacing_min_ms"] is None:
                print("  Periodic spacing: unavailable")
            else:
                print("  Periodic spacing: {} to {} ms".format(row["periodic_spacing_min_ms"], row["periodic_spacing_max_ms"]))
            print("  Counter deltas: accepted={}, worker spawns={}; {}".format(row["accepted_delta"], row["worker_spawn_delta"],
                  ", ".join("{}={}".format(key, row[key]) for key in DELIVERY)))
            print("  Lifetime peaks: connections={}, workers={}, jobs={}, cache owned bytes={}".format(row["connections_high_water"],
                  row["workers_high_water"], row["jobs_high_water"], row["cache_owned_bytes_high_water"]))
        for item in result["instances"]:
            observed = report.instances[item["instance"]].peaks
            for mode in ("short", "worker"):
                prefix = "route/" + mode + "."
                outcomes = {key[len(prefix):]: value for key, value in item["counter_deltas"].items()
                            if key.startswith(prefix + "outcome_") and value != 0}
                print("  {} {} route outcomes: {}".format(item["instance"], mode, outcomes))
            for identity, fields in OPTIONAL_FIELDS.items():
                prefix = "/".join(identity) + "."
                if not any(prefix + key in observed for key in fields):
                    continue
                values = {key: optional_value(item, identity, key) for key in fields}
                if identity[0] == "schedule" and all(value == 0 for value in values.values()):
                    continue
                if identity[0] == "capacity":
                    summary = " ".join("{}={}".format(k, display(v)) for k, v in values.items())
                elif any(value is not None for value in values.values()):
                    summary = " ".join("{}={}".format(k, "unknown" if v is None else v) for k, v in values.items() if v != 0) or "no change"
                else:
                    summary = "unknown"
                title = {"listener": "worker reports", "route": "connection results", "histogram": "connect latency buckets (ms) and SRV failover",
                         "capacity": "DNS refresh", "schedule": "DNS refresh schedule"}[identity[0]]
                if identity[0] == "schedule":
                    title = " ".join(identity[1:]) + " " + title
                elif len(identity) > 1:
                    title = identity[-1] + " " + title
                print("  {} {}: {}".format(item["instance"], title, summary))
            for name, histogram in item["histograms"].items():
                if histogram["count"] and (name.startswith("attempt_ms/") or name.startswith("route_ms/")):
                    mean = "unavailable" if histogram["mean"] is None else format(histogram["mean"], ".3g")
                    bound = histogram["percentile_upper_bounds"]["p95"]
                    print("  {} {}: samples={}, mean={} {}, p95 upper bound={} {}".format(item["instance"], name, histogram["count"],
                          mean, histogram["unit"], bound if bound is not None else "unbounded/unknown", histogram["unit"]))
        for issue in result["issue_examples"]:
            print("{}: {}:{} {} {}".format(issue["severity"], issue.get("input", "-"), issue.get("line", "-"), issue["code"], issue["detail"]))
        print("\n" + "\n".join(result["notes"]))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)
