# Access and runtime logs
`log.filename` defaults to `/var/log/mcrelay/access.log`.

## Log levels
`log.level` includes records at that level and all lower levels. Access records use this filter even when `metrics.interval` is zero. [Metrics records](metrics.md)

| `log.level` | Prefix for records at that level | Records added at this level |
| --- | --- | --- |
| 0 | `CRIT` | Critical errors, including listener bind failures. |
| 1 | `WARN` | Rejected or aborted connections, relay errors, abnormal worker exits, and resolver-helper degradation. |
| 2 (default) | `INFO` | The startup version, accepted game connections, normal relay endings, normal or expected worker exits, and enabled Metrics snapshots. |
| 3 | `INFO` | Successful upstream connections for forwarded server-list queries. |

Console messages use a level prefix such as `[INFO]`. File records also carry a timestamp. Critical messages go to stderr, and warnings and information go to stdout.

- Before configuration takes effect, startup diagnostics such as `Loading configurations from file: ...` go only to the console, at the most verbose level.
- Once the configured log is open, the startup and binding records go to both the file and the console, filtered by `log.level`. The `For more information, see log file: ...` message goes only to the console.
- At readiness, the listener redirects stdout and stderr to `/dev/null` when stdout is connected to a nonterminal destination, as is usual under systemd. When stdout is a terminal, the console continues to receive logs alongside the file.

## Record format
An access record occupies one LF-terminated line. The prefix is `[YYYY-MM-DD HH:MM:SS UTC±HH:MM] [LEVEL]`, followed by a space and the message. If the timestamp cannot be formatted, the first bracket pair is empty. The levels shown in the file are `CRIT`, `WARN`, and `INFO`.

Ordinary access and diagnostic message bodies are limited to 8191 bytes before escaping. Formatting truncates longer bodies first, then escapes the retained bytes to visible ASCII. Line feed, carriage return, tab, and backslash become `\n`, `\r`, `\t`, and `\\`. Other bytes outside printable ASCII are written as `\xhh`. Formatting keeps escape sequences intact and adds the timestamp, level, and line terminator outside the body limit. Read records by splitting on physical LF bytes before processing escape sequences.

## Source and session fields
Direct access records start with `src`, `src_port` and `src_family`. After processing an inbound PROXY header, `peer`, `peer_port`, `peer_family` and `proxy` precede the source fields. `peer` is the TCP peer and `src` is the effective client endpoint. Each family is `ipv4` or `ipv6` for the corresponding address after normalization. Address fields use bare IPv6 literals.

| `proxy` | Meaning |
| --- | --- |
| `accepted_trusted` | The trusted peer supplied the effective client endpoint. |
| `accepted_untrusted` | Policy accepted a header from an untrusted peer. The supplied endpoint is used if present. |
| `ignored_untrusted` | The listener consumed the header from an untrusted peer and used the actual socket endpoint. |
| `unknown` | The trusted peer supplied a header without a usable address pair, such as PROXY v1 `UNKNOWN` or v2 `LOCAL`. The listener used the actual socket endpoint. |

The `type` field usually reflects what the Minecraft client requests on the connection, called its intent. Modern clients specify it in the handshake's next-state field. For legacy requests, mcrelay infers the equivalent intent from the packet type.

| Intent | What the client requests | Typical log field |
| --- | --- | --- |
| STATUS | Query server-list information such as the description (MOTD) and player counts, and optionally measure latency with a ping. | `type: motd` |
| LOGIN | Start a game connection through the normal join flow, such as when a player chooses **Join Server**. | `type: game` |
| TRANSFER | Start a new game connection to the destination after a server sends the client a transfer request. [Minecraft Java Edition transfer packets](https://www.minecraft.net/en-us/article/minecraft-java-edition-1-20-5) | `type: transfer` |

The listener handles STATUS requests. Workers handle LOGIN and TRANSFER sessions.

`vhost` usually carries the requested virtual host. `dst` holds the configured address or selected SRV target name, followed by `dst_port` when the port is known. Records with a dial target carry `dst_family` and also `dst_ip` when the destination name differs from the numeric address. `dst_ip` is the address passed to the dialer, and `dst_port` applies to both destination fields. In `accept` these fields describe the connected backend. In `reject_dstnoconnect` they describe the first endpoint, even if another attempt failed last. When present, `username` comes from the client's login packet and appears after `status`.

When a dial target is available, `dst_candidates` follows `dst_family`. It describes the address families available for that destination at selection time. For example, `dst_family: ipv4, dst_candidates: dual` on an accepted connection means IPv4 won and IPv6 was available. This field is independent of the route switch and how many attempts started.

| `dst_candidates` | Evidence at selection |
| --- | --- |
| `ipv4_only` | A literal IPv4 address, only IPv4 addresses in the hosts table, or an A answer with fresh AAAA NODATA |
| `ipv6_only` | A literal IPv6 address, only IPv6 addresses in the hosts table, or an AAAA answer with fresh A NODATA |
| `dual` | The same target had usable addresses in both families |
| `unknown` | The other family lacked conclusive evidence, for example due to a pending query, expiry, lookup failure or contradictory NXDOMAIN |

For SRV routes, `dst_candidates` describes only the displayed target. The relay uses the results already available at selection time. Later [background lookups](metrics.md#dns-refresh) cannot change this request. A candidate address gives no assurance that a TCP connection to it would succeed.

For a backend dial, `attempts` counts the initial attempt (even if socket creation fails) and each additional attempt started. `connect_ms` gives the elapsed connection time in milliseconds across all attempts, excluding DNS and relay time. The same values appear on subsequent setup rejections. A target allows up to four attempts, possibly in one address family, or one attempt with `happy_eyeballs` set to `false`.

With [`srv_failover`](../configuration/mcrelay/config.jsonc) enabled, `srv_targets` follows `connect_ms` and counts the distinct SRV name and port pairs actually tried. Skipped DNS targets and background lookups do not count. A value of `1` can therefore appear even when the SRV answer contained several targets. The request can start up to 128 attempts across all targets. Without failover, the log omits `srv_targets` and `attempts` remains in the range 1–4.

This STATUS example shows a connection to the second target after three attempts in total.

```text
[2026-12-24 15:00:00 UTC+08:00] [INFO] src: 192.0.2.10, src_port: 51024, src_family: ipv4, type: motd, vhost: play.example, dst: backup.example.com, dst_port: 25566, dst_ip: 192.0.2.24, dst_family: ipv4, dst_candidates: dual, attempts: 3, connect_ms: 31, srv_targets: 2, status: accept
```

Worker records put `worker_pid` and `session` immediately before `status`. `session` combines the listener's startup UUID and a per-worker sequence number separated by `/`. Reload keeps the UUID and sequence. A new listener generates a new UUID. If UUID generation fails or the 64-bit sequence is exhausted, `worker_pid` is the sole identity field. Correlate records using the full session ID because the operating system can reuse PIDs.

## Admission and protocol statuses
These statuses use level 1 (`WARN`). A protocol mismatch names the TCP peer in `src`. A PROXY exception names it in `peer`, before any effective source has been selected.

| `status` | Additional fields | Trigger |
| --- | --- | --- |
| `reject_invalid_protocol` | `received`, `expected` | The observed framing differs from the listener mode, or the direct Minecraft input is unrecognizable. `expected` is `minecraft`, `proxy_v1`, or `proxy_v2`. `received` uses the same labels plus `unknown` when the available bytes cannot be classified. |
| `reject_proxy_exception` | `exception`, with `error` when an OS error is available | The listener refused the peer or could not finish processing the required PROXY header. |
| `abort_init` | — | The listener aborted in the initial state. Examples include early EOF, expiry of the assembly deadline, a malformed or oversized Minecraft request after a valid PROXY header, and an empty or oversized virtual host rejected during initial route parsing. |
| `abort_short` | — | The listener aborted after leaving the initial state. Examples include failure preparing a short request or response, or failure arming or reading its timer. This includes the timer for sending a worker-capacity refusal. |

When direct framing is rejected as unrecognizable, the status is `reject_invalid_protocol` with `received: unknown`. A recognized handshake with version field `0` can take the early modern compatibility path and produce `reject_motdrelay_13w41*` or `reject_gamerelay_13w41*`.

The `exception` field further identifies a PROXY failure.

| `exception` | Trigger |
| --- | --- |
| `untrusted_source` | The peer failed the trust check while the untrusted policy was `reject`. The listener rejects it before reading the header. |
| `malformed_header` | The expected PROXY version was recognized, but its header fields or framing were invalid. |
| `header_too_long` | The PROXY v1 header failed to terminate within its 107-byte limit, including the final CRLF. |
| `header_eof` | The peer closed while the listener was still receiving the required header. |
| `header_timeout` | The initial assembly deadline expired while the required header was pending. |
| `read_error` | A socket read failed while the header was pending. `error` gives the system error text. |
| `socket_endpoints_unavailable` | The listener needed the actual socket endpoints for address fallback and the lookup failed. `error` gives the system error text when available. |

```text
[2026-12-07 15:00:00 UTC+08:00] [WARN] src: 192.0.2.10, src_port: 51024, src_family: ipv4, status: reject_invalid_protocol, received: minecraft, expected: proxy_v2
[2026-12-07 15:00:01 UTC+08:00] [WARN] peer: 2001:db8::11, peer_port: 51025, peer_family: ipv6, status: reject_proxy_exception, exception: untrusted_source
```

### Capacity refusals
If the listener's shared connection capacity is exhausted, it closes the newly accepted socket silently and increments `accept_capacity_rejected_total`. An operating-system failure from `accept4()` with `EMFILE` or `ENFILE` produces a separate WARN.

If all worker slots are in use, 256 by default, the listener attempts a proxy-full response for supported client framing. It increments `worker_capacity_refusal_total` and records refusals through the global `Worker process limit reached...` WARN at most once every 10 seconds.

## Setup statuses
The additional fields below follow the source and type fields where those are present. Destination fields follow the rules above. Worker rows also carry the worker identity before `status`. The `*` in the two `13w41*` status names is a literal character.

| `status` | Connection | Level | Additional fields and trigger |
| --- | --- | --- | --- |
| `accept` | LOGIN, TRANSFER | 2 `INFO` | `vhost`, `dst`, `username`. The upstream TCP connection succeeded. A later setup rejection can still follow, and the game server may refuse the login. |
| `accept` | STATUS | 3 `INFO` | `vhost`, `dst`. The listener connected to the upstream to forward the request. |
| `reject_vhostinvalid` | STATUS, LOGIN, TRANSFER | 1 `WARN` | `vhost`, plus `username` for a worker. The requested virtual host produced no valid route. |
| `reject_dstnoresolve` | STATUS, LOGIN, TRANSFER | 1 `WARN` | `vhost`, plus `username` for a worker. If known, the worker also records the destination name in `dst` and its port in `dst_port`. There was no usable upstream endpoint after route resolution. |
| `reject_dstnoconnect` | STATUS, LOGIN, TRANSFER | 1 `WARN` | `vhost`, `dst`, plus `username` for a worker. The upstream TCP connect failed or timed out. |
| `reject_motdrelay_oldclient` | STATUS | 1 `WARN` | A hostless legacy ping received a local compatibility response asking for a direct connection. |
| `reject_motdrelay_13w41*` | STATUS | 1 `WARN` | The early modern framing received a local compatibility response asking the client to use 13w42a or later. |
| `reject_gamerelay_oldclient` | LOGIN | 1 `WARN` | The legacy login framing is unsupported. The response asks the client to use 12w04a or later. |
| `reject_gamerelay_12w17a` | LOGIN | 1 `WARN` | The 12w17a login framing is unsupported. The response asks the client to use 12w18a or later. |
| `reject_gamerelay_13w41*` | LOGIN, TRANSFER | 1 `WARN` | The early modern framing is unsupported. The record uses `type: game`, and the response asks the client to use 13w42a or later. |
| `reject_unidentproto` | Worker setup | 1 `WARN` | The worker could not identify the buffered request protocol. The record carries the source and worker identity. |
| `reject_rewritefailed` | Modern LOGIN, TRANSFER | 1 `WARN` | `dst`, `username`. The upstream connected, but the worker could not construct the rewritten initial request. |
| `reject_seedoverflow` | LOGIN, TRANSFER | 1 `WARN` | `vhost`, `dst`, `username`. The upstream connected, but the worker could not prepare the initial forwarding bytes. This covers an oversized seed, an outbound PROXY header failure, and failures in the legacy rewrite path. |

A backend connect failure handled before a short connection's total-lifetime deadline can produce `reject_dstnoconnect`. After setup, the listener closes STATUS connections silently on normal completion, ordinary socket I/O failure during relay, or expiry of the idle or total-lifetime deadline. Their relay outcomes are available in the aggregate Metrics. [Connection results](metrics.md#connection-results)

## Long-session endings
The listener writes a `disconnect` when it receives the worker's terminal relay result. The timestamp is the wall-clock time observed by the worker, with the write-time clock as a fallback. `worker_exit` uses the listener's observation time and the operating-system status when available.

| `status` | Detail | Level | Meaning |
| --- | --- | --- | --- |
| `disconnect` | `reason: closed` | 2 `INFO` | Both sides reached EOF and the relay drained both directions and propagated the half-closes. |
| `disconnect` | `reason: idle` | 2 `INFO` | The relay hit its idle deadline. By default that takes 300 seconds without a successful read or write of data. |
| `disconnect` | `reason: error` with available diagnostics | 1 `WARN` | The relay failed. `errno` gives the captured error name or its number. |
| `worker_exit` | `exit_code: <number>` | 2 `INFO` for zero, 1 `WARN` otherwise | The worker exited with the reported code. A zero code alone describes the process exit. |
| `worker_exit` | `signal: <name-or-number>` | 2 `INFO` for `SIGTERM` or `SIGINT` observed during stop, 1 `WARN` otherwise | The worker was terminated by the reported signal. |
| `worker_exit` | `reason: unknown` | 1 `WARN` | The listener determined the worker was gone and could not obtain an exit code or signal. |

When available, `side` identifies the `client` or `upstream` socket. `operation` identifies the failing operation. `poll_event` identifies an error classified from socket events. `read_eof` says whether the relay had read EOF from that socket. On a `send` or `poll_event` failure, `pending_bytes` gives the number of bytes still queued to write to that socket, when nonzero. Socket state describes what the relay observed at termination.

Each `disconnect` ends with the worker's relay statistics, even when Metrics output is disabled. The normal log level filter still applies.

| Field | Meaning |
| --- | --- |
| `relay_ms` | Time from the start of forwarding through relay termination, including idle time, measured with a monotonic clock and rounded down to milliseconds. Excludes DNS, dialing and initial request preparation. Omitted if timing failed. |
| `bytes_to_client` | Bytes successfully written to the client socket. |
| `bytes_to_upstream` | Bytes successfully written to the upstream socket, including the forwarded initial request after any rewriting and any generated PROXY header. |

The counters include only data accepted by the local sockets. They exclude unsent queue contents and cannot confirm delivery to the remote application. A zero count is valid. Setup rejections and `worker_exit` carry no relay statistics. Use the [session report](metrics-report.md#long-session-reports) to inspect individual sessions or totals by backend. Update the report and redaction tools before processing logs with these fields.

```text
[2026-12-07 15:00:00 UTC+08:00] [INFO] src: 192.0.2.10, src_port: 51024, src_family: ipv4, type: game, vhost: play.example, dst: backend.example, dst_port: 25565, dst_ip: 2001:db8::20, dst_family: ipv6, dst_candidates: dual, attempts: 2, connect_ms: 261, worker_pid: 18432, session: 2a9b84f4-7a50-46e9-bf59-25000a52651a/37, status: accept, username: Alex
[2026-12-07 15:08:12 UTC+08:00] [WARN] src: 192.0.2.10, src_port: 51024, src_family: ipv4, type: game, worker_pid: 18432, session: 2a9b84f4-7a50-46e9-bf59-25000a52651a/37, status: disconnect, reason: error, errno: EPIPE, side: client, operation: send, read_eof: true, pending_bytes: 512, relay_ms: 491873, bytes_to_client: 1853421, bytes_to_upstream: 32847
[2026-12-07 15:09:25 UTC+08:00] [WARN] peer: 127.0.0.1, peer_port: 41234, peer_family: ipv4, proxy: accepted_trusted, src: 2001:db8::11, src_port: 51025, src_family: ipv6, worker_pid: 18433, session: 2a9b84f4-7a50-46e9-bf59-25000a52651a/38, status: worker_exit, signal: SIGKILL
```

A received setup rejection concludes the attempt with its `reject_*` record. A worker that reports a quiet setup abort and exits successfully produces no session line. If a result is lost, `worker_exit` may be the only record for an attempt or may follow an existing rejection. The listener drains queued results before writing exit records, so a delivered disconnect takes precedence over the operating-system exit status.

During service stop, the listener takes a final nonblocking pass over workers after resolver shutdown. An exit from `SIGTERM` or `SIGINT` observed during stop is INFO. The listener completes shutdown after that pass even if long sessions remain active. A worker with neither a terminal result nor an observed exit at the cutoff produces no terminal access record. Abrupt termination can also leave an accept without an end record.

## Redact accepted connections
From a source checkout, use `tools/redact-accept-log.py` to convert a saved plain or gzip access log to a redacted plain log. Pass `-` to read from stdin.

```sh
python3 tools/redact-accept-log.py access.log.gz > access.redacted.log
```

With the Debian package, use `/usr/share/doc/mcrelay/examples/redact-accept-log.py` in place of `tools/redact-accept-log.py` in these commands.

The default `--scope accepted` masks `src`, `peer`, `dst`, `dst_ip`, `vhost` and `username` where present on `accept`, `reject_seedoverflow` and `reject_rewritefailed` records. It masks the `src` and `peer` addresses on `disconnect`, `worker_exit` and `abort_short`, including aborts logged before a short connection reaches the backend. On `reject_dstnoconnect` it masks the attempted IP in `dst_ip` or the numeric `dst`. Each record can be redacted on its own, so a missing or rotated `accept` does not affect its ending. Use `--scope all` to cover the same six fields on every access record, including pre-connection rejections and PROXY errors.

The script accepts both separate and combined address and port fields. It preserves ports, address families, `dst_candidates`, `attempts`, `connect_ms`, `srv_targets`, timestamps, log levels, request types, PROXY results, worker identities and ending details.

The script also collects the IP addresses in `src` on valid `accept` records and masks those IP literals throughout the input, including in records that precede an `accept`. Equivalent IPv6 spellings and IPv4-mapped IPv6 addresses match the same address. This pass preserves endpoint ports and leaves unrelated addresses and fields intact. Supply the relevant rotations as one input stream to match across files.

For a mix of compressed and plain rotations, use `gzip -cdf` to produce one plain stream in order from oldest to newest.

```sh
gzip -cdf -- access.log.2.gz access.log.1 access.log | python3 tools/redact-accept-log.py - > access.redacted.log
```

### Keep selected fields
Combine the options below to retain the fields needed for a particular investigation. For example, to compare backend names across sessions while hiding numeric destinations and client information, use `python3 tools/redact-accept-log.py --scope all --keep-backend-names access.log`.

| Option | Values retained |
| --- | --- |
| `--keep-client-ips` | Client addresses in `src`. Also disables automatic matching of accepted clients elsewhere. |
| `--keep-peer-ips` | Proxy addresses in `peer`. |
| `--keep-vhosts` | Requested virtual hosts in `vhost`. |
| `--keep-backend-names` | Names in `dst`, including selected SRV targets. |
| `--keep-backend-ips` | Numeric `dst` and resolved `dst_ip` addresses. |
| `--keep-backends` | Both backend names and backend IPs. |
| `--keep-usernames` | Player names in `username`. |

By default, an accepted client IP is masked even in a field selected for retention. Use `--no-global-client-mask` to disable this cross-record rule while continuing to mask the selected `src` fields.

### Numbered aliases
The default `--mask fixed` replaces masked values with `[REDACTED]`. Use `--mask indexed` to correlate records by client, peer, virtual host, backend name, backend IP or player name. Each category has its own sequence, for example `[CLIENT-1]`, `[PEER-1]`, `[VHOST-1]`, `[BACKEND-1]`, `[IP-1]` and `[USER-1]`. Equivalent IP spellings share a number. Global client matches use the client alias wherever they appear.

The mapping exists only in memory for one invocation. Supply all relevant rotations together. The script reserves existing aliases anywhere in the input, including diagnostics and rejected connections, before assigning new numbers. It cannot tell whether identical aliases from separate runs represent the same entity. Numbered output reveals repeated activity and relationships between records. Use fixed masks when sharing those relationships would be inappropriate.

### Force specific values to be hidden
Explicit rules always use `[REDACTED]`, even with numbered aliases, retained fields or global client matching disabled. Each option can be repeated.

| Option | Matches |
| --- | --- |
| `--redact-ip IP_OR_CIDR` | An individual IP or network anywhere in the log, including startup messages and diagnostics. |
| `--redact-network CIDR` | The same network rule with a required prefix length. |
| `--redact-file PATH` | One address or CIDR per line. Blank lines and text after `#` are ignored. |
| `--redact-domain NAME` | A complete `vhost` or backend name in `dst`. A final dot is ignored. Subdomains require separate rules. |
| `--redact-username NAME` | A complete `username` on an access record. |

Name rules ignore ASCII case and apply to rejected requests as well as accepted ones. They only match the named fields. Supply the original name or copy its escaped spelling from the log. For example, both `--redact-username 'Änne'` and `--redact-username '\xc3\x84nne'` match the logged UTF-8 name `\xc3\x84nne`.

CIDRs must specify the network address with host bits clear. IPv4 rules and IPv4-mapped prefixes of length 96 or longer match both plain IPv4 and its mapped IPv6 form. A broader IPv6 network also matches any mapped IPv6 literals it contains. For example, `::/0` masks `::ffff:192.0.2.14` and leaves the plain IPv4 literal `192.0.2.14` untouched unless another rule applies.

For example, a local `private-ips.txt` might contain these entries.

```text
192.0.2.14
198.51.100.0/24  # Private backend pool
2001:db8:1::/48
```

```sh
python3 tools/redact-accept-log.py --scope all --mask indexed \
    --keep-backends --keep-usernames --redact-file private-ips.txt \
    --redact-domain private.example --redact-username Alex access.log.gz > access.redacted.log
```

The script validates rules and selected records before writing to stdout. It stages the decompressed input in a private temporary file. Allow space for the original log and use a separate output path. Invalid rules, unresolved ambiguity in fields requiring redaction or a damaged gzip input stop processing before output. Check the result before sharing. Other records may still contain original addresses or names outside these rules.

Client text can resemble a status field. If every interpretation of a rejected login falls outside the default scope, the script still applies global IP rules. When `--scope all` or an explicit name rule requires those fields, a unique worker PID boundary can identify the rejection in logs with separate address and port fields. The script rejects conflicting interpretations involving an accepted connection, a post-connect failure or a failed dial with a recorded IP.

## Runtime records
Startup and runtime diagnostics share the configured file with access records. `Starting mcrelay <full-version> on PID <pid>...` identifies the running build. `Binding on <IP> port <PORT>` and `Bind Successful.` track socket binding. Reload diagnostics also separate the listening address from its port, for example `Listening endpoint changed to ::1 port 25565.` The listener logs an INFO record when initial route warm-up completes and it begins accepting clients. When the warm-up deadline expires first, it accepts clients with a WARN and continues prewarming. A pause caused by local resolver capacity or memory pressure is WARN, and resumption is INFO.

After the timestamp and level prefix, access messages begin with `src:` or `peer:`. The same file can contain `metrics schema=1` records in 48-line INFO batches and `resolver_helper` events. Helper `degraded` events are limited to one eligible log attempt per 10 seconds per helper slot. `event_loss` has its own 10-second limit. `recovered` is written at INFO as each recovery is observed, subject to the log-level filter. [Metrics record recognition](metrics.md#record-recognition-and-batching) · [Helper events](metrics.md#helper-event-grammar)

## Files, rotation, and reload
The logger opens the final path component with `O_NOFOLLOW` and requires a regular file. Parent directories may be symlinks. Before reusing its open log descriptor for an ordinary record or Metrics batch, the listener compares the device, inode, mode, owner, and group. If the listener does not own the file, it also checks effective write access, including named ACLs.

Startup and validation of a new log pathname on reload can create the file. Runtime append opens use existing files without `O_CREAT`, including the listener's opens after rotation, its use of an earlier pathname, and worker opens. The supplied logrotate rules rename the old file and create its replacement with the configured permissions. An append already in flight can land in the old file. The next append checks the replacement. A missing or unwritable pathname can prevent a write.

`SIGUSR1` reload starts with `Reloading config from file: ...`. A rejected candidate leaves the active configuration in effect. Candidate validation warnings and the messages `Configuration file unchanged.` and `Configuration reloaded.` use the pathname and level in effect when reload began. A Metrics `disable` snapshot also uses those settings. After a successful switch, Metrics `reconfigure` snapshots and warnings from arming the new Metrics timer use the new settings.

A hosts-only reload uses the active log settings, with `Local static host table reloaded.` for a manual reload and `Local static host table reloaded automatically.` for an automatic reload.

Workers open the pathname captured at launch for their setup records. The listener writes terminal records with the same captured pathname and level, so a session can span rotations or a log-path reload. Keep an old log pathname writable until the corresponding sessions have ended if you need their terminal records.
