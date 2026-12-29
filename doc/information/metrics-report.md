# Offline Metrics reports
`tools/metrics-report.py` is a standalone, read-only consumer of mcrelay schema-1 Metrics and long-session access records. It requires Python 3.8 or later and uses only the standard library. It does not connect to or control mcrelay, open a network endpoint, or change the server's metrics output. Python is not a dependency of the daemon.

## Run it
Read the current log and all numbered rotations from a directory:

```sh
python3 tools/metrics-report.py /var/log/mcrelay
```

The default basename is `access.log`; use `--log-name relay.log` for a different configuration. This option also recognizes explicit rotation families without a `.log` suffix, for example `--log-name relay /var/log/mcrelay/relay*`. Files can be plain or gzip-compressed. Numbered rotations are processed in descending numeric order, followed by the current file: `.14.gz`, `.11.gz`, `.2.gz`, `.1`, `access.log`. Missing rotation numbers are allowed; data completeness is determined from snapshot rows and sequences rather than filenames.

Explicit inputs and shell globs also work:

```sh
python3 tools/metrics-report.py /var/log/mcrelay/access.log*
python3 tools/metrics-report.py --format json access_with_metrics.log.gz > report.json
python3 tools/metrics-report.py --format csv /var/log/mcrelay > instances.csv
gzip -cd access.log.2.gz | python3 tools/metrics-report.py -
```

Consecutive inputs belonging to the same logrotate family are sorted oldest first. Other filenames and stdin retain their supplied order, so list differently named excerpts chronologically. Gzip is detected by its header, including on stdin. Reading multiple files preserves a batch across rotation boundaries between complete physical lines. A physical record missing its final LF is invalid; two partial physical records are never stitched together or resynchronized in the middle.

The default text report summarizes delivery health, log volume, periodic spacing, per-instance counter deltas, lifetime capacity peaks, route outcomes, and nonempty attempt/route latency histograms. JSON contains the detailed counters, current gauges, limits, sampled gauge maxima, all histograms, and bounded diagnostic examples. CSV has one summary row per instance, including its snapshot sizes, periodic spacing and connection-result deltas.

Debian packages also include the optional script at `/usr/share/doc/mcrelay/examples/metrics-report.py`; use that path with `python3` when running the packaged copy.

## Select a Metrics window
Select a full instance ID and either or both inclusive time bounds. Use an explicit timezone offset, UTC `Z` or `z`, or a timestamp copied from the log prefix without its brackets.

```sh
python3 tools/metrics-report.py --instance 520-13-472639800 --since 2026-12-16T08:47:29Z \
  --until '2026-12-23 16:47:29 UTC+08:00' /var/log/mcrelay
```

Keep rotations containing startup records. The reader validates all inputs and binds the build before applying selectors. JSON `counts`, helper events, byte shares and diagnostics cover the input. `selection` describes the requested window and matching count. Instance summaries, their byte counts and aggregate deltas cover only selected complete snapshots. A time filter excludes snapshots with no timestamp. Ambiguous coverage produces diagnostics. Errors outside the window still affect the exit status.

Use `--intervals` with the same selectors to include only complete pairs fully inside the window. Trustworthy cumulative counters retain their first-to-last difference across a sequence gap. The gap remains a validation error and breaks interval pairing. Disconnected selections or decreasing uptime invalidate the combined duration and deltas. A wall-clock second may contain multiple snapshots. Rates use elapsed monotonic uptime. The reader never prorates a partial interval. `--sessions` rejects these selectors so it can pair events across the entire input.

## Review delivery
```sh
python3 tools/metrics-report.py --review --cadence 900 /var/log/mcrelay
python3 tools/metrics-report.py --review --instance 520-13-472639800 --cadence 900 --format json access.log > review.json
```

Use the configured Metrics interval in seconds (300–86400) as `--cadence`. The tool never infers the intended period from observed spacing. This mode accepts the same window selectors as the summary. It returns one verdict per instance with the observed endpoints, delivery deltas, periodic spacing and interval coverage. JSON identifies `mode=review` and `review_schema=1`. CSV adds the delivery fields to each instance row.

| Verdict | Meaning |
| --- | --- |
| `FAIL` | A known violation such as cadence over one hour, format drops, scheduler failures or more than 1% missed ticks. |
| `INCOMPLETE` | Fewer than seven elapsed days or 168 complete snapshots, missing cadence or unavailable required deltas. |
| `REVIEW` | Check gaps, rejected snapshots, timing, recovered logger errors or Metrics transitions. |
| `PASS` | The saved window meets these delivery checks. Evaluate traffic, resource costs and log volume separately. |

The first applicable verdict wins. All reasons remain visible. The reader counts complete cadence periods in the monotonic span and checks the 1% limit before rounding. A regular seven-day run at 900 s normally has 673 snapshots including the baseline. Startup, reconfiguration, disable and shutdown snapshots do not count as periodic ticks.

With a known cadence, a window shorter than one period has zero expected ticks. Any recorded increase in missed ticks then gives `FAIL`. The reader allows one tick of rounding uncertainty when comparing periodic intervals plus misses with expected ticks. A larger discrepancy adds `check_cadence`, even in a short window. Without `--cadence`, both checks remain unavailable.

A successful configuration or hosts reload can occur between samples without changing the Metrics timer. Review records these unscoped notices in input order. A notice alone cannot establish which instance or route changed. Keep delivery and policy windows separate. Inspect the effective configuration when comparing behavior before and after a reload. Verdicts are independent of exit status. For example, a valid short capture returns 0 even with `INCOMPLETE`, and a sequence gap still returns 1.

### DNS refresh backlog
Each review shows the last periodic observation, peak periodic pending count, tracked keys, outstanding refresh interests and keys in backoff. Completed and failed counts cover the selected snapshot window. Completions per second use the actual positive elapsed time. [Refresh completions](metrics.md#dns-refresh) include transient results. Versions with SRV failover count periodic and on-demand refresh work together. Older builds without these fields show `N/A`.

`backlog.transient` shows the last periodic count of keys waiting to recheck an uncacheable DNS answer (`refresh_transient_current`). These keys are not yet due, so a `clear` backlog can coexist with a positive count. Shutdown cleanup preserves the last periodic observation. The count does not affect backlog classification or the delivery verdict.

Older snapshots and saved review JSON may lack this measurement. A missing value gives no evidence about whether refresh stopped. Review and comparison output distinguish it from a measured zero using `N/A` in text, `null` in JSON and an empty CSV cell where applicable. Interval reports show a signed change only when both snapshots include the gauge. Comparisons require both measurements for a difference and a nonzero baseline for a percentage.

For each three consecutive complete periodic snapshots, let `D` be the first pending count minus the last, and `C` the increase in completions. Apply the first matching rule.

| State | Observation |
| --- | --- |
| `unknown` | Fewer than three usable samples or unreliable measurements |
| `clear` | Latest pending count is zero |
| `stalled` | All three counts are positive, no refresh completed and pending stayed level or grew |
| `draining` | Pending fell by more than one quarter of completions (`4 × D > C`) |
| `persistent` | All three counts exceed eight and `4 × D ≤ C` |
| `observed` | Other small or intermittent queues |

A sequence gap, invalid counter, non-increasing uptime, reload or nonperiodic snapshot breaks the series. Shutdown cleanup leaves the last periodic observation intact. A small queue may repeatedly coincide with an expiry wave. The threshold of eight reflects the current burst allowance and applies only to `persistent`. A single pending key can still show no progress. Check failures and backoff changes alongside a stall. Zero completions and failures cannot tell whether a query was dispatched.

The report merges overlapping triples of the same pressure state into one episode. It keeps the worst observed state, counts of persistent and stalled episodes and the longest episode even after recovery. Each span uses its original first and latest observations. Pending and backoff changes are signed end-minus-start differences. Sample times bound the evidence. They cannot prove uninterrupted pressure, identify the bottleneck or establish cache freshness between samples.

## Compare two reviews
Save one instance per file. Select each window independently, especially across restarts.

```sh
python3 tools/metrics-report.py --review --cadence 900 --instance "$old_id" --format json older/ > before.json
python3 tools/metrics-report.py --review --cadence 900 --instance "$new_id" --format json newer/ > after.json
python3 tools/metrics-report.py --compare before.json after.json
```

`--compare` accepts two single-instance review JSON documents in before/after order. It accepts short windows and displays both verdicts. Apply Metrics selectors when creating the reviews. Compare build, coverage, enabled helper slots, traffic mix and sampled cache occupancy first. An enabled helper can be recovering. TCP accepts include later rejections. Short and worker rates use route starts. The sampled cache peak can miss activity between snapshots.

The report compares counts and rates over each actual duration, DNS dispatch waits and attempts, refresh activity, route waits, connection outcomes and retries. Duration means use the corresponding sample counts. Concurrent operations can overlap. Check sample errors, denominators and differences in workload before drawing conclusions.

JSON lists metrics with `before`, `after`, `delta` and `change_pct` values. CSV uses one row per metric. The delta is after minus before. A percentage requires a nonzero baseline. A measured zero remains zero. Unavailable values use `N/A` in text, JSON `null` or empty CSV cells. Each review identifies absent and unreliable counters in `unavailable_counters`.

## Interval reports
Use `--intervals` to see when DNS attempts, refresh work, route waits and connection outcomes occurred. For a listener emitting every 900 seconds, two consecutive periodic snapshots normally cover 15 minutes. The first and last windows can be shorter.

```sh
python3 tools/metrics-report.py --intervals /var/log/mcrelay
python3 tools/metrics-report.py --intervals --format csv access.log.1.gz access.log > intervals.csv
python3 tools/metrics-report.py --intervals --format json access.log > intervals.json
```

The reader pairs consecutive sequence numbers from the same instance, including pairs across log rotations. Each endpoint must be a complete, valid snapshot. A gap, a rejected snapshot or a decrease in monotonic uptime breaks the pair. The next consecutive pair can still be reported. With one valid snapshot and no errors, the report succeeds with zero intervals and CSV produces no output. `--intervals` and `--sessions` are mutually exclusive.

Each interval includes both sequence numbers, wall-clock timestamps, snapshot reasons and the version when known. `span_seconds` uses the difference in monotonic uptime, even when two snapshots share a wall-clock second. Reconfiguration, disable and shutdown records can create irregular intervals. Compare counts over equal durations or divide by the actual positive duration for rates.

- Text summarizes each pair, including DNS attempts by query type, refresh outcomes and backlog, cache changes and results for short connections and workers.
- CSV writes one row per pair. Compare `attempt_srv_dispatched`, `attempt_ms_srv_mean`, `schedule_interactive_srv_refresh_joined`, `route_short_resolution_waited` and `route_ms_short_mean` to find periods when SRV work and slow routing coincide. These are interval totals and means across routes. They cannot attribute a specific delay to a specific request. The `_p95_upper` columns give bucket bounds in milliseconds.
- JSON keeps the usual instance and aggregate summaries and adds `counts.intervals` and an `intervals` array. Each item has `first` and `last` endpoints, `counter_deltas` and `histograms` calculated over that pair, and end-of-interval `current` values and `limits`. Signed `gauge_changes` subtract the starting values from the ending values and exclude lifetime high-water marks. A drop in cache storage therefore appears as a negative number.

To measure [SRV failover](metrics.md#connection-results), compare `srv_failover_started`, `srv_failover_ok`, `srv_failover_unavailable` and `srv_failover_limited` for each request mode. For example, the short-request success count appears as `histogram/route_ms/short.srv_failover_ok` in JSON counter deltas and `histogram_route_ms_short_srv_failover_ok` in CSV. These fields count requests. The corresponding `dial_fallback_ok` also includes success on a later address at the same target. Refresh counts combine periodic maintenance and one-time backup lookups.

A missing optional field or an invalid counter delta makes the affected comparison unknown. Later valid pairs can still report that field even if its whole-instance delta is unknown. Instance summaries can span sequence gaps, so the sum of available intervals can differ from a summary. Diagnostics and exit codes still cover the entire input.

The reader buffers the selected output in a temporary file until it finishes reading all inputs. This keeps memory bounded by the instance limit and avoids returning a partial report for a truncated gzip file. Allow temporary space for the interval rows, especially for detailed JSON output.

## Long-session reports
Use `--sessions` to read the LOGIN and TRANSFER access records. It accepts the same files, directories, gzip streams and rotation order as the Metrics report. It also works on logs collected with Metrics disabled. To redact `src` or `peer`, keep the field label and the comma-space separator. The address value can be cleared or replaced with printable ASCII text that contains no comma-space separator. Keep the separate port and family fields when present. In older logs the combined address and port can be replaced as one value. [Access log format](logging.md#long-session-endings)

```sh
python3 tools/metrics-report.py --sessions /var/log/mcrelay
python3 tools/metrics-report.py --sessions --format json access.log.1.gz access.log > sessions.json
python3 tools/metrics-report.py --sessions --format csv /var/log/mcrelay > sessions.csv
```

The report pairs records by the full startup UUID and worker sequence, including pairs split across rotations. It counts records with only a worker PID as unkeyed. Log files from before session logging and ordinary STATUS records are ignored. Text summarizes coverage by request type and virtual host, terminal statuses, disconnect reasons, elapsed time and uncompressed session-log volume. JSON adds one row per session with its worker PID, timestamps, available address families, backend endpoint and ending details. CSV exports those rows. Client IPs, peer IPs and usernames stay out of these reports. Destination fields are available from records with the separate address and port format, including records already redacted by `redact-accept-log.py`. CSV prefixes an apostrophe to virtual hosts and destination values that a spreadsheet could interpret as a formula. JSON preserves the logged value.

Text and JSON (`by_destination_family`) group observed `accept` and `reject_dstnoconnect` records by `dst_candidates` and `dst_family`, including after redaction. For example, `dual -> ipv4` means both families were available and IPv4 won on success or was tried first on failure. Different upstreams can contribute to the same group. An explicit `unknown` means the other family could not be classified. Records without `dst_candidates` stay out of these groups and have a JSON `null` or an empty CSV cell for that field.

Session JSON and CSV include `attempts`, `connect_ms` and `srv_targets` when logged. Missing fields are null or empty. The elapsed time covers overlapping attempts once. `srv_targets` counts only the targets actually tried. The address-family grouping refers to the winning target on success and the first attempted target on failure. The reader accepts 1–4 attempts without `srv_targets`. With that field present, it requires `1 <= srv_targets <= attempts <= 128` and `attempts <= 4 * srv_targets`. In aggregate reports, `dial_multiple`, `dial_fallback_ok` and `dial_budget_limited` count requests, while each family’s connection results and latency samples count individual attempts.

- `paired` has an `accept` and an observed end. `accept_only` and `end_only` describe which records appear in the supplied logs. An `accept` marks a successful upstream TCP connect, so a rejection before that connect, such as `reject_vhostinvalid` or `reject_dstnoconnect`, normally appears as `end_only`. Rotation history, log level and abrupt shutdown can also affect coverage.
- A disconnect or setup rejection takes precedence when a `worker_exit` also appears. The separate worker-exit fields preserve the listener's observation time and the signal, exit code or unknown status. The fallback `end_time` for `worker_exit` is the time the listener observed the exit.
- `duration_seconds` is the wall-clock difference from `accept` to `disconnect`. It includes any remaining setup after `accept` and has one-second resolution. An absent, reversed or incomplete timestamp pair leaves it unavailable, as do setup rejections and worker-exit fallbacks.
- `relay_ms` measures the relay phase on the worker's monotonic clock, including idle time. Each session's microseconds are rounded down to whole milliseconds. The sum can therefore differ from a conversion of the aggregate Metrics `relay_sum_us`.
- `bytes_to_client` and `bytes_to_upstream` count bytes successfully written to each socket, including any forwarded initial bytes and generated PROXY header. See [connection results](metrics.md#connection-results). A disconnect can supply both byte counts even when the clock sample or matching accept is missing. Old records and worker-exit fallbacks leave these fields unavailable (JSON `null`, empty CSV cells). Zero is a measured value.
- Identical observations count once toward pairing while their physical input bytes still count. Conflicting observations for a session are reported and excluded. The report skips records with ambiguous worker identity boundaries and counts them in `ambiguous_lines` with a warning. A virtual host is unknown if its boundary with the destination is ambiguous. The report uses the host on `accept` when available.

Text and JSON (under `relay`) summarize the available disconnect observations. The totals cover the whole relay of each session ending in the input, including traffic before the first log file. Sessions still open contribute no samples. Check the separate time and byte sample counts when log levels, rotation or mixed versions limit coverage.

Session mode exits with 0 for a report with at least one recognized session and no data errors. It returns 1 for data errors or when there are no recognizable session IDs, and 2 for input or usage errors. `--max-sessions` bounds the number of retained IDs at 100,000 by default. Raise the limit for an intentionally larger analysis.

### Group long sessions by backend
Add `--by-backend` to group the complete session input by the logged destination and port. Supply all rotations together so a restart or reload between records does not cut a pair. STATUS requests have no worker session.

```sh
python3 tools/metrics-report.py --sessions --by-backend /var/log/mcrelay
python3 tools/metrics-report.py --sessions --by-backend --format csv access.log.1.gz access.log > backends.csv
```

JSON replaces the individual sessions and virtual-host groups with a `by_backend` array. CSV writes one row per group. Both keep `dst` and `dst_port` separate. Text combines them when the port is available, for example `[2001:db8::1]:25565`. A known name without a port stays separate from the same name with a port. Missing destinations, historical combined endpoints and the fixed `[REDACTED]` mask share an unknown group. [Numbered aliases](logging.md#keep-selected-fields) such as `[BACKEND-1]` and `[IP-1]` remain distinct. Process each independent redaction run separately because another run can reuse the same numbers.

| Fields | Interpretation |
| --- | --- |
| `sessions`, `accepted`, `paired`, `accept_only`, `end_only` | Each valid session contributes once. `accepted` counts sessions with a visible `accept` record. |
| `rejected`, `connected` | An observed rejection counts once. An accept, disconnect, `reject_seedoverflow` or `reject_rewritefailed` confirms a successful upstream TCP connection. A post-connect rejection can count in both columns even when the log level hides the accept. |
| `ipv4`, `ipv6`, `family_unknown` | Selected address family for connected sessions. Missing family information contributes to `family_unknown`. |
| `multi_attempt`, `attempts_reported` | Sessions reporting at least two attempts, alongside the number reporting any attempt count. The first attempt can still win. Only aggregate Metrics report `dial_fallback_ok`. |
| `srv_failover_ok`, `srv_targets_reported` | Confirmed TCP connections after trying at least two SRV targets, alongside the number reporting a target count, including failures. |
| `relay_sum_ms`, `relay_samples` | Sum of reported relay durations and number of sessions with a timing sample. Concurrent sessions contribute their full durations. |
| `bytes_to_client`, `bytes_to_upstream`, `byte_samples` | Directional totals and number of sessions reporting the pair. A standalone disconnect contributes to the unknown backend group. |

For successful connections the group identifies the winner. When all attempts fail, the log names only the first endpoint. It cannot identify the full sequence or each target's delay. With no observations of a family, optional attempt field, relay duration or traffic, the corresponding totals are unavailable (`N/A` in text, JSON `null`, empty CSV cells). Sample counts remain zero. An explicit zero total means the field was observed.

## Validation and exit status
The consumer recognizes metrics/helper records only after an exact logger prefix at the start of a physical LF-delimited line. Text embedded in an ordinary access record is ignored. It validates schema 1's required key order, unique keys, dimensions, unsigned values, row order, all 48 rows, and the documented gauge/route/histogram relationships. Unique optional trailing keys are accepted; unknown schema versions are reported without being interpreted as schema 1. Helper events use their separate closed grammar.

Duplicate/missing rows, invalid records, out-of-order sequences, sequence gaps, counter decreases, changed limits, and invalid histogram deltas are reported. A malformed row matching the currently assembled instance/sequence invalidates that batch even if its other 48 valid rows are present. Only complete batches passing row structure and snapshot consistency checks enter the report. Late records for earlier sequences are reported and ignored. Cross-snapshot failures are reported separately, with affected counter deltas made unknown where applicable.

The reader checks the [dial and SRV counter relationships](metrics.md#connection-results) across the route and route-duration rows for each request mode. An invalid cumulative relationship rejects the snapshot. A violation between snapshots produces `invalid_dial_delta` and makes the affected counter delta unknown. Comparisons skip unavailable or saturated counters.

| Exit | Meaning |
| --- | --- |
| 0 | At least one complete snapshot and no validation errors; inspect warnings too |
| 1 | Data validation errors, or no complete snapshots; a report is still produced |
| 2 | Usage/input failure, including unreadable files or invalid gzip; no complete report is produced |

Counter saturation is a warning. A saturated or decreasing field has a JSON `null` delta, which also propagates to its aggregate and histogram interpretation; it must not be treated as an exact zero. Missing/unbounded histogram percentile bounds also use `null`. With CSV output, unknown values are empty cells and validation errors are summarized on stderr; use JSON for diagnostic details.

The reader streams input without retaining whole files or every snapshot. It retains baseline/latest/current batches and spacing extrema per instance, plus bounded diagnostic examples. `--max-instances` bounds retained instance and unmatched-startup state (default 1024); exceeding it is an input error. Physical records longer than 64 KiB are drained as one record, and metrics/helper messages still have their independent 2048-byte limit. Input files are never modified.

## Interpret the result
- `counts.input_bytes` is the uncompressed size of all inputs. `counts.metrics_bytes` counts physical lines whose message begins with `metrics schema=` after a recognized logger prefix, including unknown schemas and rejected rows. Both counts include prefixes and any terminating LF. `metrics_byte_percent` gives the percentage of all input bytes occupied by these lines. Empty input has no percentage.
- Per instance, `complete_snapshot_bytes` sums the physical bytes of rows in its complete snapshots. `mean_snapshot_bytes` divides that sum by the number of complete snapshots, including the first one. Periodic spacing uses the monotonic uptime difference from the preceding complete snapshot to a periodic snapshot of the same instance. The extrema are unavailable until such a pair exists.
- Deltas use the first complete snapshot of each instance as its baseline. Instances are never subtracted from each other. Data before the first available complete snapshot is outside that observation window. JSON `aggregate_counter_deltas` sums only those independent window deltas.
- Lifetime high-water marks are reported separately and never summed across instances. They can reflect activity before the observation window. Sampled gauge peaks describe only sampled values; module-owned bytes are not RSS.
- In a `cache` row, `publish_limit` counts publications rejected at a capacity limit. An increase is a valid counter delta. The `limit_changed` diagnostic applies to changes in a configured capacity such as `cache_owned_byte_limit` within one instance.
- Duration sums are recorded in microseconds, while reported duration means and histogram bounds are in milliseconds. TTL stays in seconds and assembly size in bytes. Percentiles are inclusive bucket upper bounds, not exact measurements.
- When a route row has a complete set of unsaturated relay outcomes, its unsaturated timing sample count may be smaller than or equal to their sum. A higher count invalidates the snapshot. If the changes in connect latency buckets contradict one another or their sample count, all bucket, sample-count and duration-sum deltas for that request mode and address family become unknown. Other families and connect outcomes retain their own deltas.
- A startup record `Starting mcrelay <full-version> on PID <pid>...` can associate a build with the next matching metrics instance in input order only when its first complete snapshot has `seq=1 reason=startup`. Retain rotations containing both records. An old record is never used to infer a version for an instance first observed through reload or a later snapshot, even with the same PID. A consumed record is not reused. Historical, incomplete-startup or partial logs without this evidence report `version: null` / `version=unknown`; no wall-clock proximity, release date or currently installed binary is used to guess. PID-only startup records cannot establish identity across omitted process starts, so supply a continuous startup log for attribution.
- [DNS refresh](metrics.md#dns-refresh) adds optional supervisor gauges and counter deltas. JSON keeps the latest gauges in `current` and their sampled maxima in `sampled_gauge_peaks`. CSV includes the latest gauges. A missing gauge is absent from JSON and blank in CSV. Missing counters make their deltas unknown. Text omits schedule groups with all zero deltas.
- The reader checks refresh subsets per priority and query type. An impossible count or nonzero field on the wrong priority invalidates the snapshot. A subset that increases faster than its unsaturated parent raises `invalid_refresh_delta` and makes the affected delta unknown. Compare `refresh_joined` with route wait histograms before attributing latency changes to refresh.
- Connection results are optional extensions of the existing listener, route and route-duration rows. JSON and CSV report the per-instance deltas, including IPv4/IPv6 connect outcomes and latency buckets, relay results, bytes sent and worker report loss. Older logs and fields missing within an instance produce JSON `null` and empty CSV cells. The combined delta is unknown when any included instance lacks the field. Text output omits groups absent from all complete snapshots of an instance. An observed group displays `unknown` when every delta is unavailable and `no change` when all deltas are known zeros. [Field definitions](metrics.md#connection-results)
- The default Metrics mode counts ordinary access records as ignored lines. Route `ready` is not an end-to-end connection success rate. Helper events and failure counters need operational context, especially for older builds that reported expected exits during service stop.
- This report supplies observation evidence. It does not automatically accept production CPU/RSS cost, authorize DNS/health policy changes, or prove behavior under a load absent from the sample.

## Regression coverage
`tests/fixtures/metrics/` contains anonymized excerpts from the supplied production archive. Run the standard-library regression suite directly with `python3 tests/metrics_report.py`, or use CTest's `metrics_report` case. The CTest `session_logging` case also reports on logs written by the daemon across reload and rotation. CMake registers the Python tests when Python 3.8+ is available. The C-only build remains available without Python.
