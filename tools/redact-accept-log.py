#!/usr/bin/env python3
"""Copy an mcrelay log with selected access fields and matching IP addresses redacted."""

import argparse
from contextlib import ExitStack
import gzip
import io
import ipaddress
import os
import re
import sys
import tempfile
import zlib


MAX_U64 = (1 << 64) - 1
LOG_PREFIX = re.compile(rb"\[[^\]\r\n]*\] \[(?P<level>CRIT|WARN|INFO)\] ")
ACCESS_PREFIX = re.compile(rb"(?:\[[^\]\r\n]*\][ \t]*)*(?:src:|peer:)")
ENDPOINT = rb"[^,]*(?:,(?! )[^,]*)*"
PORT = rb"[0-9]{1,5}"
FAMILY = rb"ipv[46]"
PEER_FIELDS = rb", peer_port: " + PORT + rb", peer_family: " + FAMILY
ACCESS_HEADER = re.compile(
    rb"(?:peer: (?P<peer>" + ENDPOINT + rb")(?P<peer_fields>" + PEER_FIELDS + rb")?, proxy: (?P<proxy>accepted_trusted|accepted_untrusted|ignored_untrusted|unknown), )?"
    rb"src: (?P<src>" + ENDPOINT + rb")(?P<src_fields>, src_port: " + PORT + rb", src_family: " + FAMILY + rb")?(?=, )")
PROXY_REJECTION = re.compile(
    rb"peer: (?P<peer>" + ENDPOINT + rb")(?P<peer_fields>" + PEER_FIELDS + rb")?, status: reject_proxy_exception, exception: "
    rb"(?:untrusted_source|malformed_header|header_too_long|header_eof|header_timeout|read_error|socket_endpoints_unavailable)(?:, error: .+)?")
REQUEST_TYPE = re.compile(rb", type: (motd|game|transfer)(?=, )")
REDACTED_STATUS = re.compile(
    rb"(?:^|[, \t])status:[ \t]*(?:accept|disconnect|worker_exit|reject_seedoverflow|reject_rewritefailed|reject_dstnoconnect|abort_short)(?=$|[, \t])")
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
    b"disconnect": (rb", reason: (?:closed|idle|(?P<error>error)(?:, errno: (?:E[A-Z0-9_]+|[1-9][0-9]{0,9}))?"
                    rb"(?:, side: (?:client|upstream))?(?:, operation: (?:validate|clock_gettime|fcntl|poll|poll_event|recv|send|shutdown))?"
                    rb"(?:, read_eof: (?:true|false))?(?:, pending_bytes: [0-9]{1,20})?)"
                    rb"(?:(?:, relay_ms: (?P<relay_ms>[0-9]{1,20}))?, bytes_to_client: (?P<bytes_to_client>[0-9]{1,20}), bytes_to_upstream: (?P<bytes_to_upstream>[0-9]{1,20}))?"),
    b"worker_exit": rb", (?:signal: (?P<signal>SIG[A-Z0-9]+|[1-9][0-9]{0,2})|exit_code: (?P<exit_code>[0-9]{1,3})|reason: unknown)",
}
ROUTE_STATUSES = {b"accept", b"reject_dstnoresolve", b"reject_dstnoconnect", b"reject_seedoverflow"}
REDACTED_STATUSES = {b"accept", b"reject_seedoverflow", b"reject_rewritefailed", b"disconnect", b"worker_exit", b"abort_short"}
DESTINATION_PORT = re.compile(rb":" + PORT + rb"$")
DESTINATION_FIELDS = re.compile(
    rb"(?P<name>" + ENDPOINT + rb")(?:, dst_port: (?P<port>" + PORT + rb")(?:, dst_ip: (?P<ip>" + ENDPOINT + rb"))?"
    rb"(?:, dst_family: (?P<family>" + FAMILY + rb")(?:, dst_candidates: (?P<candidates>ipv[46]_only|dual|unknown)"
    rb"(?P<dial>, attempts: (?P<attempts>[1-9][0-9]{0,2}), connect_ms: (?P<ms>[0-9]{1,20})(?:, srv_targets: (?P<targets>[1-9][0-9]{0,2}))?)?)?)?)?")
SOURCE_ENDPOINT = re.compile(rb"(?:[^:\[\]]*|\[[^\]]*\])(:" + PORT + rb")")
# A logged dst endpoint can contain an unbracketed IPv6 address followed by a port.
ADDRESS_TOKEN = re.compile(
    rb"(?P<dst_field>, dst: )(?P<dst_address>\[[0-9a-fA-F:.]+\]|[0-9a-fA-F:.]+)(?P<dst_port>:" + PORT + rb")(?=, (?!dst_port: ))"
    rb"|\[[0-9a-fA-F:.]+\]"
    rb"|(?<![A-Za-z0-9_.:])(?:(?<!-)(?P<label>[A-Za-z_][A-Za-z0-9_.-]*:))?"
    rb"(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![A-Za-z0-9_]|\.[A-Za-z0-9_])"
    rb"|(?=[0-9a-fA-F.]*:)[0-9a-fA-F:.]+(?![A-Za-z0-9_:]|\.[A-Za-z0-9_]))")
MASK = b"[REDACTED]"
INDEXED_MASK = re.compile(rb"\[(?:CLIENT|PEER|VHOST|BACKEND|IP|USER)-[1-9][0-9]*\]")
LOG_ESCAPES = {ord("\n"): br"\n", ord("\r"): br"\r", ord("\t"): br"\t", ord("\\"): br"\\"}


def parse_address(text):
    if text.startswith(b"[") and text.endswith(b"]"):
        text = text[1:-1]
    try:
        return ipaddress.ip_address(text.decode("ascii"))
    except ValueError:
        return None


def address_key(address):
    """Share client identities and aliases across equivalent IPv4 spellings."""
    if isinstance(address, ipaddress.IPv6Address):
        return address.ipv4_mapped or address
    return address


def endpoint_field(line, header, name, kind):
    start, end = header.span(name)
    if header[name + "_fields"] is None:
        legacy = SOURCE_ENDPOINT.fullmatch(line, start, end)
        if legacy:
            end = legacy.start(1)
    return kind, start, end


def destination_fields(line, start, end, status, split):
    """Return sensitive spans only. Preserve all other bytes, including legacy ports."""
    fields = []
    unresolved = status == b"reject_dstnoresolve"
    boundary = line.rfind(b", dst: ", start, end)
    if status == b"reject_rewritefailed":
        if boundary != start:
            return None
    else:
        if not line.startswith(b", vhost: ", start, end):
            return None
        if status == b"reject_vhostinvalid" or (boundary < 0 and split and unresolved):
            return [(b"VHOST", start + len(b", vhost: "), end)]
        if boundary < 0:
            return None
        fields.append((b"VHOST", start + len(b", vhost: "), boundary))

    start = boundary + len(b", dst: ")
    match = None
    if not split:
        port = DESTINATION_PORT.search(line, start, end)
        if port is None:
            return None
        end = port.start()
    elif unresolved and start == end:
        return fields
    else:
        match = DESTINATION_FIELDS.fullmatch(line, start, end)
        if (match is None or not match["name"] or (not unresolved and (match["port"] is None or match["family"] is None))
                or (match["port"] is not None and int(match["port"]) > 65535) or (match["ip"] is not None and match["family"] is None)):
            return None
        candidates = match["candidates"]
        if candidates and candidates.endswith(b"_only") and candidates != match["family"] + b"_only":
            return None
        if match["dial"]:
            targets = int(match["targets"] or b"1")
            if unresolved or int(match["ms"]) > MAX_U64 or not targets <= int(match["attempts"]) <= min(128, 4 * targets):
                return None
        end = match.end("name")
    kind = b"IP" if parse_address(line[start:end]) is not None else b"BACKEND"
    fields.append((kind, start, end))
    if match and match["ip"] is not None:
        fields.append((b"IP", *match.span("ip")))
    return fields


def selected_by_default(status, kind):
    return status in REDACTED_STATUSES or (status == b"reject_dstnoconnect" and kind == b"IP")


def login_fields(line, start, level, split, inspect_all):
    candidate = worker = None
    count = worker_count = 0
    sensitive = False
    for match in LOGIN_STATUS.finditer(line, start):
        status = match["status"]
        if level != (b"INFO" if status == b"accept" else b"WARN"):
            continue
        if status not in ROUTE_STATUSES and status not in (b"reject_rewritefailed", b"reject_vhostinvalid"):
            continue
        fields = destination_fields(line, start, match.start(), status, split)
        if fields is None:
            continue
        # A later candidate can still require masking after several harmless rejections.
        count += 1
        sensitive = sensitive or any(selected_by_default(status, kind) for kind, _, _ in fields)
        if count > 1 and sensitive:
            raise ValueError("ambiguous access record")
        fields.append((b"USER", match.end(), len(line)))
        candidate = status, fields
        if split and match["worker"] is not None:
            worker_count += 1
            worker = candidate
    if candidate is None:
        raise ValueError("unrecognized access record")
    if count == 1:
        return candidate
    if not inspect_all:
        # Every interpretation is outside the default scope. Global IP rules still apply.
        return b"reject", []
    # Split endpoints postdate worker PIDs. Legacy records have no such discriminator.
    if worker_count == 1:
        return worker
    raise ValueError("ambiguous access record")


def status_fields(line, start, level, split):
    end = line.rfind(b", status: ", start)
    if end >= 0:
        status = line[end + len(b", status: "):]
        if level == b"WARN" and status in (b"reject_motdrelay_oldclient", b"reject_motdrelay_13w41*") and start == end:
            return status, []
        if (level == b"INFO" and status == b"accept") or (level == b"WARN" and status in (b"reject_vhostinvalid", b"reject_dstnoresolve", b"reject_dstnoconnect")):
            if status == b"reject_dstnoresolve" and line.startswith(b", vhost: ", start, end):
                return status, [(b"VHOST", start + len(b", vhost: "), end)]
            fields = destination_fields(line, start, end, status, split)
            if fields is not None:
                return status, fields
    raise ValueError("unrecognized access record")


def valid_ending(level, status, fields):
    if status == b"disconnect":
        # The worker reports microseconds and reserves UINT64_MAX for a missing sample.
        if fields["relay_ms"] is not None and int(fields["relay_ms"]) > (MAX_U64 - 1) // 1000:
            return False
        if fields["bytes_to_client"] is not None and (int(fields["bytes_to_client"]) > MAX_U64 or int(fields["bytes_to_upstream"]) > MAX_U64):
            return False
        return level == (b"WARN" if fields["error"] else b"INFO")
    if fields["signal"] in (b"SIGINT", b"SIGTERM", b"2", b"15"):
        return level in (b"INFO", b"WARN")
    code = fields["exit_code"]
    if code is None:
        return level == b"WARN"
    exit_code = int(code)
    return exit_code <= 255 and level == (b"INFO" if exit_code == 0 else b"WARN")


def access_details(line, start, level, split, inspect_all):
    terminal = TERMINAL_STATUS.match(line, start)
    if terminal:
        status = terminal["status"]
        has_type = terminal["kind"] is not None
        fields = re.fullmatch(TERMINAL_FIELDS[status], line[terminal.end():])
        if (has_type != (status == b"disconnect") or re.fullmatch(WORKER_IDENTITY, terminal["identity"]) is None
                or fields is None or not valid_ending(level, status, fields)):
            raise ValueError("unrecognized session ending")
        return status, []
    if level == b"WARN":
        if line[start:] == b", status: abort_short":
            return b"abort_short", []
        if LISTENER_REJECTION.fullmatch(line, start) or WORKER_REJECTION.fullmatch(line, start):
            return b"reject", []
    kind = REQUEST_TYPE.match(line, start)
    if kind is None:
        raise ValueError("unrecognized access record")
    if kind[1] == b"motd":
        return status_fields(line, kind.end(), level, split)
    if kind[1] == b"game" and level == b"WARN" and LOGIN_REJECTION.fullmatch(line, kind.end()):
        return b"reject", []
    return login_fields(line, kind.end(), level, split, inspect_all)


def access_fields(raw, inspect_all):
    if b"src:" not in raw and b"peer:" not in raw:
        return None, []
    line = raw.rstrip(b"\r\n")
    if not inspect_all and REDACTED_STATUS.search(line) is None:
        return None, []
    prefix = LOG_PREFIX.match(line)
    if prefix is None:
        if ACCESS_PREFIX.match(line):
            raise ValueError("invalid access log prefix")
        return None, []
    if not line.startswith((b"src:", b"peer:"), prefix.end()):
        return None, []
    level = prefix["level"]
    header = ACCESS_HEADER.match(line, prefix.end())
    if header is None:
        rejection = PROXY_REJECTION.fullmatch(line, prefix.end())
        if level == b"WARN" and rejection:
            return b"reject_proxy_exception", [endpoint_field(line, rejection, "peer", b"PEER")]
        raise ValueError("unrecognized access record")
    fields = []
    if header["proxy"]:
        fields.append(endpoint_field(line, header, "peer", b"PEER"))
    fields.append(endpoint_field(line, header, "src", b"CLIENT"))
    status, details = access_details(line, header.end(), level, header["src_fields"] is not None, inspect_all)
    return status, fields + details


class AddressRules:
    """Group networks by prefix length so lookups do not scan the whole rules file."""

    def __init__(self, args):
        self.prefixes = {}
        for value in args.redact_ip:
            self.add(value, "--redact-ip")
        for value in args.redact_network:
            if "/" not in value:
                raise ValueError("--redact-network requires a CIDR prefix")
            self.add(value, "--redact-network")
        for path in args.redact_file:
            with open(path, "rb") as source:
                for number, line in enumerate(source, 1):
                    value = line.partition(b"#")[0].strip()
                    if value:
                        self.add(value.decode("ascii", "replace"), "{} line {}".format(path, number))

    def add(self, value, location):
        try:
            if "%" in value or ("/" in value and not re.fullmatch(r"[0-9]{1,3}", value.partition("/")[2])):
                raise ValueError
            network = ipaddress.ip_network(value, strict=True)
        except ValueError:
            raise ValueError("invalid IP address or CIDR in {}".format(location)) from None
        address = network.network_address
        if network.version == 6 and address.ipv4_mapped is not None:
            network = ipaddress.ip_network((address.ipv4_mapped, network.prefixlen - 96))
        masks = self.prefixes.setdefault(network.version, {})
        masks.setdefault(int(network.netmask), set()).add(int(network.network_address))

    def __contains__(self, address):
        masks = self.prefixes.get(address.version, {})
        value = int(address)
        return any((value & mask) in networks for mask, networks in masks.items())


def name_key(value):
    return value.lower().rstrip(b".")


def name_rules(names, normalize):
    """Accept both copied log text and names rendered by escape_default() in src/basic.c."""
    rules = set()
    for name in names:
        raw = os.fsencode(name)
        escaped = bytearray()
        for byte in raw:
            if byte in LOG_ESCAPES:
                escaped.extend(LOG_ESCAPES[byte])
            elif byte < 0x20 or byte >= 0x7f:
                escaped.extend(b"\\x%02x" % byte)
            else:
                escaped.append(byte)
        rules.add(normalize(raw))
        rules.add(normalize(bytes(escaped)))
    return rules


class Redactor:
    def __init__(self, args):
        self.rules = AddressRules(args)
        self.domains = name_rules(args.redact_domain, name_key)
        self.users = name_rules(args.redact_username, bytes.lower)
        if b"" in self.domains or b"" in self.users:
            raise ValueError("empty domain or username rule")
        self.keep = set(args.keep)
        self.all_access = args.scope == "all"
        self.inspect_all = self.all_access or bool(self.domains or self.users)
        self.indexed = args.mask == "indexed"
        self.collect_clients = b"CLIENT" not in self.keep and not args.no_global_client_mask
        self.clients = set()
        self.aliases = {}
        self.reserved = set()
        self.next_index = {}

    def mask(self, kind, key):
        if not self.indexed:
            return MASK
        if isinstance(key, bytes) and (key == MASK or INDEXED_MASK.fullmatch(key)):
            return key
        aliases = self.aliases.setdefault(kind, {})
        if key not in aliases:
            index = self.next_index.get(kind, 1)
            while b"[%s-%d]" % (kind, index) in self.reserved:
                index += 1
            aliases[key] = b"[%s-%d]" % (kind, index)
            self.next_index[kind] = index + 1
        return aliases[key]

    def global_mask(self, address):
        if address is not None:
            key = address_key(address)
            # A broad IPv6 prefix can cover a mapped literal without covering native IPv4.
            if address in self.rules or (key != address and key in self.rules):
                return MASK
            if key in self.clients:
                return self.mask(b"CLIENT", key)
        return None

    def field(self, status, kind, value):
        if ((kind == b"USER" and value.lower() in self.users)
                or (kind in (b"VHOST", b"BACKEND") and name_key(value) in self.domains)):
            return MASK
        address = parse_address(value)
        replacement = self.global_mask(address)
        if replacement is not None:
            return replacement
        selected = self.all_access or selected_by_default(status, kind)
        if not selected or kind in self.keep:
            return value
        return self.mask(kind, address_key(address) or value)

    def collect(self, raw):
        status, fields = access_fields(raw, self.inspect_all)
        if self.indexed:
            # Previous runs may have left aliases in diagnostics and out-of-scope records.
            self.reserved.update(INDEXED_MASK.findall(raw))
        for kind, start, end in fields:
            if self.collect_clients and status == b"accept" and kind == b"CLIENT":
                address = parse_address(raw[start:end])
                if address is not None:
                    self.clients.add(address_key(address))

    def redact(self, raw):
        status, fields = access_fields(raw, self.inspect_all)
        if fields:
            chunks = []
            offset = 0
            for kind, start, end in fields:
                chunks.append(raw[offset:start])
                chunks.append(self.field(status, kind, raw[start:end]))
                offset = end
            chunks.append(raw[offset:])
            raw = b"".join(chunks)
        if self.clients or self.rules.prefixes:
            raw = self.redact_addresses(raw)
        return raw

    def redact_addresses(self, line):
        header = None
        if b", dst: " in line:
            prefix = LOG_PREFIX.match(line)
            if prefix:
                header = ACCESS_HEADER.match(line, prefix.end())
        legacy = header is not None and header["src_fields"] is None

        def replace_address(match):
            original = match[0]
            if match["dst_field"] is not None:
                address, port = match["dst_address"], match["dst_port"]
                if not legacy and parse_address(address + port) is not None:
                    # Only legacy access records unconditionally end dst with a port.
                    address, port = address + port, b""
                mask = self.global_mask(parse_address(address))
                return match["dst_field"] + mask + port if mask else original
            text = original.rstrip(b".")
            address = parse_address(text)
            label = b""
            # An apparent label can be the first hextet of a complete IPv6 address.
            if address is None and match["label"] is not None:
                label = match["label"]
                address = parse_address(text[len(label):])
            mask = self.global_mask(address)
            return label + mask + original[len(text):] if mask else original

        return ADDRESS_TOKEN.sub(replace_address, line)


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
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("input", help="plain or gzip log, or '-' for stdin. The redacted log is written to stdout.")
    parser.add_argument("--scope", choices=("accepted", "all"), default="accepted", help="mask accepted connections and related records (default) or all access records")
    parser.add_argument("--mask", choices=("fixed", "indexed"), default="fixed", help="use [REDACTED] (default) or per-run numbered aliases")
    parser.add_argument("--no-global-client-mask", action="store_true", help="mask client IPs only in selected source fields, without matching them throughout the log")
    keep = parser.add_argument_group("keep selected fields", "Explicit redaction rules always take precedence.")
    parser.set_defaults(keep=[])
    for option, kind, description in (
            ("client-ips", b"CLIENT", "client addresses (also disables global client matching)"),
            ("peer-ips", b"PEER", "proxy peer addresses"),
            ("vhosts", b"VHOST", "requested virtual hosts"),
            ("backend-names", b"BACKEND", "backend names, including selected SRV targets"),
            ("backend-ips", b"IP", "numeric destinations and resolved backend addresses"),
            ("usernames", b"USER", "player names")):
        keep.add_argument("--keep-" + option, dest="keep", action="append_const", const=kind, help="keep " + description)
    keep.add_argument("--keep-backends", action="store_true", help="keep both backend names and IPs")
    force = parser.add_argument_group("always replace with [REDACTED]", "Each rule can be repeated.")
    force.add_argument("--redact-ip", action="append", default=[], metavar="IP_OR_CIDR", help="match IP literals throughout the log")
    force.add_argument("--redact-network", action="append", default=[], metavar="CIDR", help="match an IP network throughout the log")
    force.add_argument("--redact-file", action="append", default=[], metavar="PATH", help="read one IP or CIDR per line with optional # comments")
    force.add_argument("--redact-domain", action="append", default=[], metavar="NAME", help="match a full vhost or backend name")
    force.add_argument("--redact-username", action="append", default=[], metavar="NAME", help="match a full player name")
    args = parser.parse_args(argv)
    if args.keep_backends:
        args.keep.extend((b"BACKEND", b"IP"))
    number = 0
    try:
        redactor = Redactor(args)
        with ExitStack() as inputs:
            raw = sys.stdin.buffer if args.input == "-" else inputs.enter_context(open(args.input, "rb"))
            prefix = raw.read(2)
            source = inputs.enter_context(io.BufferedReader(PrefixReader(raw, prefix)))
            if prefix == b"\x1f\x8b":
                source = inputs.enter_context(gzip.GzipFile(fileobj=source))
            # Validate before output. Later accepts can change the alias of an earlier peer or destination.
            staged = inputs.enter_context(tempfile.TemporaryFile())
            for number, raw in enumerate(source, 1):
                redactor.collect(raw)
                staged.write(raw)
            staged.seek(0)
            for number, line in enumerate(staged, 1):
                sys.stdout.buffer.write(redactor.redact(line))
            sys.stdout.buffer.flush()
    except (OSError, EOFError, ValueError, zlib.error) as error:
        location = " at line {}".format(number) if number else ""
        print("redact-accept-log{}: {}".format(location, error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
