#!/usr/bin/env python3
"""Copy an mcrelay log with accepted connections and their endings redacted."""

import argparse
from contextlib import ExitStack
import gzip
import io
import ipaddress
import re
import sys
import tempfile
import zlib


LOG_PREFIX = re.compile(rb"\[[^\]\r\n]*\] \[(?P<level>CRIT|WARN|INFO)\] ")
ACCESS_PREFIX = re.compile(rb"(?:\[[^\]\r\n]*\][ \t]*)*(?:src:|peer:)")
ENDPOINT = rb"[^,]*(?:,(?! )[^,]*)*"
ACCESS_HEADER = re.compile(
    rb"(?:peer: (?P<peer>" + ENDPOINT + rb"), proxy: (?P<proxy>accepted_trusted|accepted_untrusted|ignored_untrusted|unknown), )?"
    rb"src: (?P<src>" + ENDPOINT + rb")(?=, )")
PROXY_REJECTION = re.compile(
    rb"peer: " + ENDPOINT + rb", status: reject_proxy_exception, exception: "
    rb"(?:untrusted_source|malformed_header|header_too_long|header_eof|header_timeout|read_error|socket_endpoints_unavailable)(?:, error: .+)?")
REQUEST_TYPE = re.compile(rb", type: (motd|game|transfer)(?=, )")
REDACTED_STATUS = re.compile(rb"(?:^|[, \t])status:[ \t]*(?:accept|disconnect|worker_exit|reject_seedoverflow|reject_rewritefailed|abort_short)(?=$|[, \t])")
WORKER_IDENTITY = rb"[0-9]{1,10}(?:, session: [0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/[1-9][0-9]{0,19})?"
LOGIN_STATUS = re.compile(
    rb"(?P<worker>, worker_pid: " + WORKER_IDENTITY + rb")?"
    rb", status: (?P<status>[a-z0-9_]+), username: ")
LOGIN_REJECTION = re.compile(rb"(?:, worker_pid: " + WORKER_IDENTITY + rb")?, status: reject_gamerelay_(?:oldclient|12w17a|13w41\*)")
LISTENER_REJECTION = re.compile(
    rb", status: (?:abort_init|reject_invalid_protocol, received: (?:minecraft|proxy_v1|proxy_v2|unknown), expected: (?:minecraft|proxy_v1|proxy_v2))")
WORKER_REJECTION = re.compile(rb"(?:, worker_pid: " + WORKER_IDENTITY + rb")?, status: reject_unidentproto")
TERMINAL_STATUS = re.compile(
    rb"(?P<kind>, type: (?:game|transfer))?, worker_pid: (?P<identity>[^,]*(?:, session: [^,]*)?), status: (?P<status>disconnect|worker_exit)(?=$|, )")
TERMINAL_FIELDS = {
    b"disconnect": rb", reason: (?:closed|idle|(?P<error>error)(?:, errno: (?:E[A-Z0-9_]+|[1-9][0-9]{0,9}))?)",
    b"worker_exit": rb", (?:signal: (?P<signal>SIG[A-Z0-9]+|[1-9][0-9]{0,2})|exit_code: (?P<exit_code>[0-9]{1,3})|reason: unknown)",
}
ROUTE_STATUSES = {b"accept", b"reject_dstnoresolve", b"reject_dstnoconnect", b"reject_seedoverflow"}
REDACTED_SETUPS = {b"accept", b"reject_seedoverflow", b"reject_rewritefailed"}
PORT = rb":[0-9]{1,5}"
DESTINATION_PORT = re.compile(PORT + rb"$")
SOURCE_ENDPOINT = re.compile(rb"(?:[^:\[\]]*|\[[^\]]*\])(" + PORT + rb")")
# A logged dst endpoint can contain an unbracketed IPv6 address followed by a port.
ADDRESS_TOKEN = re.compile(
    rb"(?P<dst_field>, dst: )(?P<dst_address>\[[0-9a-fA-F:.]+\]|[0-9a-fA-F:.]+)(?P<dst_port>" + PORT + rb")(?=, )"
    rb"|\[[0-9a-fA-F:.]+\]"
    rb"|(?<![A-Za-z0-9_.:])(?:(?<!-)(?P<label>[A-Za-z_][A-Za-z0-9_.-]*:))?"
    rb"(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![A-Za-z0-9_]|\.[A-Za-z0-9_])"
    rb"|(?=[0-9a-fA-F.]*:)[0-9a-fA-F:.]+(?![A-Za-z0-9_:]|\.[A-Za-z0-9_]))")
MASK = b"[REDACTED]"


def route_port(details):
    if details.startswith(b", vhost: ") and b", dst: " in details:
        port = DESTINATION_PORT.search(details)
        if port:
            return port[0]
    return None


def login_setup_fields(details, level):
    candidates = set()
    for match in LOGIN_STATUS.finditer(details):
        status = match["status"]
        if level != (b"INFO" if status == b"accept" else b"WARN"):
            continue
        setup = details[:match.start()]
        port = route_port(setup) if status in ROUTE_STATUSES else None
        if status == b"reject_rewritefailed" and setup.startswith(b", dst: "):
            match_port = DESTINATION_PORT.search(setup)
            port = match_port[0] if match_port else None
        if port is not None or status == b"reject_vhostinvalid" and setup.startswith(b", vhost: "):
            candidates.add((status, match["worker"] or b"", port))
    if not candidates:
        raise ValueError("unrecognized access record")
    redacted = {candidate for candidate in candidates if candidate[0] in REDACTED_SETUPS}
    if not redacted:
        return None
    if len(candidates) != 1:
        # A delimiter in a field can obscure which status, identity or port to keep.
        raise ValueError("ambiguous access record")
    return redacted.pop()


def redact_source(endpoint):
    match = SOURCE_ENDPOINT.fullmatch(endpoint)
    return MASK + (match[1] if match else b"")


def parse_address(text):
    if text.startswith(b"[") and text.endswith(b"]"):
        text = text[1:-1]
    try:
        address = ipaddress.ip_address(text.decode("ascii"))
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        return address.ipv4_mapped or address
    return address


def source_address(endpoint):
    match = SOURCE_ENDPOINT.fullmatch(endpoint)
    return parse_address(endpoint[:match.start(1)] if match else endpoint)


def redact_accepted_addresses(line, accepted_addresses):
    def replace_address(match):
        original = match[0]
        if match["dst_field"] is not None:
            if parse_address(match["dst_address"]) in accepted_addresses:
                return match["dst_field"] + MASK + match["dst_port"]
            return original
        text = original.rstrip(b".")
        address = parse_address(text)
        if address in accepted_addresses:
            return MASK + original[len(text):]
        label = match["label"]
        # An apparent label can be the first hextet of a complete IPv6 address.
        if address is None and label is not None and parse_address(text[len(label):]) in accepted_addresses:
            return label + MASK + original[len(text):]
        return original

    return ADDRESS_TOKEN.sub(replace_address, line)


def redact_status_setup(details, level):
    setup, separator, status = details.rpartition(b", status: ")
    if separator:
        port = route_port(setup)
        if status == b"accept" and level == b"INFO" and port is not None:
            return b", vhost: " + MASK + b", dst: " + MASK + port + separator + status
        if level == b"WARN" and (
                status == b"reject_dstnoconnect" and port is not None
                or status in (b"reject_vhostinvalid", b"reject_dstnoresolve") and setup.startswith(b", vhost: ")
                or status in (b"reject_motdrelay_oldclient", b"reject_motdrelay_13w41*") and not setup):
            return None
    raise ValueError("unrecognized access record")


def valid_ending_level(level, status, fields):
    if status == b"disconnect":
        return level == (b"WARN" if fields["error"] else b"INFO")
    if fields["signal"] in (b"SIGINT", b"SIGTERM", b"2", b"15"):
        return level in (b"INFO", b"WARN")
    code = fields["exit_code"]
    if code is None:
        return level == b"WARN"
    exit_code = int(code)
    return exit_code <= 255 and level == (b"INFO" if exit_code == 0 else b"WARN")


def redact_details(details, level):
    terminal = TERMINAL_STATUS.match(details)
    if terminal:
        status = terminal["status"]
        has_type = terminal["kind"] is not None
        fields = re.fullmatch(TERMINAL_FIELDS[status], details[terminal.end():])
        if (has_type != (status == b"disconnect") or re.fullmatch(WORKER_IDENTITY, terminal["identity"]) is None
                or fields is None or not valid_ending_level(level, status, fields)):
            raise ValueError("unrecognized session ending")
        return status, details
    if level == b"WARN":
        if details == b", status: abort_short":
            return b"abort_short", details
        if LISTENER_REJECTION.fullmatch(details) or WORKER_REJECTION.fullmatch(details):
            return None
    kind = REQUEST_TYPE.match(details)
    if kind is None:
        raise ValueError("unrecognized access record")
    setup = details[kind.end():]
    if kind[1] == b"motd":
        redacted = redact_status_setup(setup, level)
        return (b"accept", kind[0] + redacted) if redacted is not None else None
    if kind[1] == b"game" and level == b"WARN" and LOGIN_REJECTION.fullmatch(setup):
        return None
    fields = login_setup_fields(setup, level)
    if fields is None:
        return None
    status, identity, port = fields
    vhost = b"" if status == b"reject_rewritefailed" else b", vhost: " + MASK
    return status, kind[0] + vhost + b", dst: " + MASK + port + identity + b", status: " + status + b", username: " + MASK


def redact_record(raw, accepted_addresses):
    line = raw.rstrip(b"\r\n")
    if REDACTED_STATUS.search(line) is None:
        return raw
    prefix = LOG_PREFIX.match(line)
    if prefix is None:
        if ACCESS_PREFIX.match(line):
            raise ValueError("invalid access log prefix")
        return raw
    if not line.startswith((b"src:", b"peer:"), prefix.end()):
        return raw
    level = prefix["level"]
    header = ACCESS_HEADER.match(line, prefix.end())
    if header is None:
        if level == b"WARN" and PROXY_REJECTION.fullmatch(line, prefix.end()):
            return raw
        raise ValueError("unrecognized access record")
    redacted = redact_details(line[header.end():], level)
    if redacted is None:
        return raw
    status, details = redacted
    if status == b"accept":
        address = source_address(header["src"])
        if address is not None:
            accepted_addresses.add(address)
    proxy = b"peer: " + redact_source(header["peer"]) + b", proxy: " + header["proxy"] + b", " if header["proxy"] else b""
    return prefix[0] + proxy + b"src: " + redact_source(header["src"]) + details + raw[len(line):]


class PrefixReader(io.RawIOBase):
    """Replay the gzip detection prefix without owning the underlying stream."""

    def __init__(self, source, prefix):
        super().__init__()
        self.source = source
        self.prefix = prefix

    def readable(self):
        return True

    def readinto(self, target):
        if not self.prefix:
            return self.source.readinto(target)
        data, self.prefix = self.prefix[:len(target)], self.prefix[len(target):]
        target[:len(data)] = data
        return len(data)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="plain or gzip log, or '-' for stdin. The redacted log is written to stdout.")
    args = parser.parse_args(argv)
    number = 0
    try:
        with ExitStack() as inputs:
            raw = sys.stdin.buffer if args.input == "-" else inputs.enter_context(open(args.input, "rb"))
            prefix = raw.read(2)
            source = inputs.enter_context(io.BufferedReader(PrefixReader(raw, prefix)))
            if prefix == b"\x1f\x8b":
                source = inputs.enter_context(gzip.GzipFile(fileobj=source))
            # Stage one copy so later accepts can also redact earlier records from files and stdin.
            staged = inputs.enter_context(tempfile.TemporaryFile())
            accepted_addresses = set()
            for number, raw in enumerate(source, 1):
                staged.write(redact_record(raw, accepted_addresses))
            staged.seek(0)
            for number, line in enumerate(staged, 1):
                if accepted_addresses:
                    line = redact_accepted_addresses(line, accepted_addresses)
                sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
    except (OSError, EOFError, ValueError, zlib.error) as error:
        location = " at line {}".format(number) if number else ""
        print("redact-accept-log{}: {}".format(location, error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
