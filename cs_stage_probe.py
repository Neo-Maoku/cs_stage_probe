#!/usr/bin/env python3
from __future__ import annotations

import argparse
import http.client
import ipaddress
import socket
import ssl
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlparse


SETTINGS_BUFFER_SIZE = 6144
OBFUSCATION_KEY = 0x2E

TYPE_SHORT = 1
TYPE_INT = 2
TYPE_PTR = 3

SETTING_PROTOCOL = 1
SETTING_PORT = 2
SETTING_DOMAINS = 8
SETTING_USERAGENT = 9
SETTING_SUBMITURI = 10
SETTING_C2_VERB_GET = 26
SETTING_C2_VERB_POST = 27
SETTING_WATERMARKHASH = 36
SETTING_WATERMARK = 37
SETTING_HOST_HEADER = 54

STRICT_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
X86_CHECKSUM = 92
X64_CHECKSUM = 93
X64_DECODER_LENGTH = 63
X86_DECODER_LENGTHS = list(range(53, 89))


@dataclass(frozen=True)
class ProbePath:
    path: str
    arch_hint: str = ""
    source: str = ""


@dataclass
class DomainPair:
    host: str
    uri: str


@dataclass
class ParsedStageConfig:
    protocol: int = 0
    port: int = 0
    watermark: int = 0
    watermark_hash: str = ""
    submit_uri: str = ""
    host_header: str = ""
    user_agent: str = ""
    verb_get: str = ""
    verb_post: str = ""
    domains: List[DomainPair] = field(default_factory=list)
    setting_ids: List[int] = field(default_factory=list)


@dataclass
class AnalysisResult:
    probe_path: str = ""
    status: str = ""
    arch: str = ""
    payload_start: int = 0
    decoder_length: int = 0
    settings_offset: int = 0
    config: ParsedStageConfig = field(default_factory=ParsedStageConfig)
    raw_body: bytes = b""


class StageProbeError(Exception):
    pass


def redact_url(value: str) -> str:
    if not value:
        return value
    parsed = urlparse(value)
    if parsed.scheme and parsed.netloc:
        base = f"{parsed.scheme}://<redacted-host>"
        if parsed.port:
            base += f":{parsed.port}"
        path = parsed.path or ""
        if path:
            base += "/<redacted-path>"
        return base
    return "<redacted>"


def redact_path_value(path: str) -> str:
    if not path:
        return ""
    return "<redacted-path>"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Probe a stage endpoint and extract embedded Beacon settings."
    )
    parser.add_argument("--base", help="Base URL to probe, for example https://127.0.0.1:443")
    parser.add_argument("--file", help="Decode a saved raw HTTP body from disk")
    parser.add_argument(
        "--profile",
        help="Optional profile path used to add explicit http-stager uri_x86/uri_x64 targets",
    )
    parser.add_argument("--host", help="Optional Host header and TLS SNI override")
    parser.add_argument("--ua", default="cs-stage-probe/1.0", help="User-Agent header")
    parser.add_argument(
        "--timeout", type=float, default=15.0, help="Socket timeout in seconds"
    )
    parser.add_argument(
        "--arch",
        choices=("auto", "x86", "x64"),
        default="auto",
        help="Expected architecture",
    )
    parser.add_argument(
        "--prefix-max",
        type=int,
        default=4096,
        help="Max prefix bytes to scan before the encoded stage payload",
    )
    parser.add_argument(
        "--insecure",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Skip TLS certificate verification",
    )
    parser.add_argument(
        "--save-dir",
        help="Optional directory to save successful raw HTTP bodies",
    )
    parser.add_argument(
        "--path",
        action="append",
        default=[],
        help="Additional path to probe (repeatable)",
    )
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        help="Extra header in 'Key: Value' format (repeatable)",
    )
    parser.add_argument(
        "--redact",
        action="store_true",
        help="Redact extracted C2 values in stdout for screenshots or shared reports",
    )

    args = parser.parse_args()

    if not args.base and not args.file:
        parser.error("either --base or --file is required")

    headers = parse_header_list(args.header)

    if args.file:
        body = Path(args.file).read_bytes()
        result = analyze_stage_response(
            body,
            expected_arch=args.arch,
            prefix_max=args.prefix_max,
        )
        result.probe_path = args.file
        print_stage_summary(result, redact=args.redact)
        return 0

    targets = build_probe_paths(args.profile, args.path)
    if args.redact:
        print(f"Base URL: {redact_url(args.base)}")
    else:
        print(f"Base URL: {args.base}")
    if args.host:
        value = "<redacted-host>" if args.redact else args.host
        print(f"Host override: {value}")
    print("Probe order:")
    for item in targets:
        path_value = redact_path_value(item.path) if args.redact else item.path
        print(f"  - {path_value} [{item.arch_hint or 'auto'}, {item.source}]")
    print()

    successes = 0
    for target in targets:
        full_url = join_url(args.base, target.path)
        display_url = redact_url(full_url) if args.redact else full_url
        print(f"[*] GET {display_url}", end="")
        if args.host:
            host_value = "<redacted-host>" if args.redact else args.host
            print(f"  Host={host_value}", end="")
        if headers:
            headers_value = "<redacted-headers>" if args.redact else headers
            print(f"  Headers={headers_value}", end="")
        print()

        try:
            status, body = fetch_url(
                full_url,
                timeout=args.timeout,
                insecure=args.insecure,
                host_override=args.host,
                user_agent=args.ua,
                extra_headers=headers,
            )
            expected_arch = args.arch if args.arch != "auto" else (target.arch_hint or "auto")
            result = analyze_stage_response(
                body,
                expected_arch=expected_arch,
                prefix_max=args.prefix_max,
            )
        except Exception as exc:
            path_value = redact_path_value(target.path) if args.redact else target.path
            print(f"[-] {path_value}: {exc}")
            continue

        successes += 1
        result.probe_path = target.path
        result.status = status
        result.raw_body = body
        path_value = redact_path_value(target.path) if args.redact else target.path
        print(f"[+] {path_value} decoded successfully")
        print_stage_summary(result, redact=args.redact)
        print()

        if args.save_dir:
            save_raw_body(Path(args.save_dir), target, body)

    if successes == 0:
        raise SystemExit("no candidate path returned a decodable stage")
    return 0


def parse_header_list(items: Sequence[str]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for item in items:
        if ":" not in item:
            raise StageProbeError(f"invalid --header {item!r}, expected 'Key: Value'")
        key, value = item.split(":", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            raise StageProbeError(f"invalid --header {item!r}, empty key")
        headers[key] = value
    return headers


def build_probe_paths(profile_path: Optional[str], user_paths: Sequence[str]) -> List[ProbePath]:
    targets = [
        ProbePath("/stager64", "x64", "builtin"),
        ProbePath(generate_strict_checksum_path(X64_CHECKSUM), "x64", "checksum8"),
        ProbePath("/stager", "x86", "builtin"),
        ProbePath(generate_strict_checksum_path(X86_CHECKSUM), "x86", "checksum8"),
    ]

    if profile_path:
        targets.extend(load_profile_stager_paths(Path(profile_path)))

    for path in user_paths:
        targets.append(ProbePath(normalize_path(path), "", "user"))

    deduped: List[ProbePath] = []
    seen = set()
    for item in targets:
        key = (item.path, item.arch_hint)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped


def join_url(base: str, path: str) -> str:
    return urljoin(base if base.endswith("/") else base + "/", path.lstrip("/"))


def fetch_url(
    url: str,
    timeout: float,
    insecure: bool,
    host_override: Optional[str],
    user_agent: str,
    extra_headers: Dict[str, str],
) -> Tuple[str, bytes]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise StageProbeError(f"unsupported scheme {parsed.scheme!r}")
    if not parsed.hostname:
        raise StageProbeError(f"unable to parse hostname from {url!r}")

    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        if parsed.scheme == "https":
            context = ssl.create_default_context()
            if insecure:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            sni_name = make_sni_name(host_override or host)
            if sni_name:
                sock = context.wrap_socket(sock, server_hostname=sni_name)
            else:
                sock = context.wrap_socket(sock)

        request_host = host_override or format_host_header(host, port, parsed.scheme)
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {request_host}",
            f"User-Agent: {user_agent}",
            "Connection: close",
        ]
        for key, value in extra_headers.items():
            lines.append(f"{key}: {value}")
        lines.extend(["", ""])
        sock.sendall("\r\n".join(lines).encode("utf-8"))

        response = http.client.HTTPResponse(sock)
        response.begin()
        body = response.read()
        status = f"{response.status} {response.reason}"
        if response.status < 200 or response.status >= 300:
            raise StageProbeError(f"http {status} ({len(body)} bytes)")
        return status, body
    finally:
        sock.close()


def format_host_header(host: str, port: int, scheme: str) -> str:
    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        return host
    return f"{host}:{port}"


def make_sni_name(value: str) -> Optional[str]:
    host = strip_optional_port(value)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    return None


def strip_optional_port(value: str) -> str:
    if not value:
        return value
    if value.startswith("["):
        end = value.find("]")
        if end != -1:
            return value[1:end]
    if value.count(":") == 1:
        host, port = value.rsplit(":", 1)
        if port.isdigit():
            return host
    return value


def analyze_stage_response(
    body: bytes,
    expected_arch: str,
    prefix_max: int,
) -> AnalysisResult:
    archs = ["x64", "x86"]
    if expected_arch == "x64":
        archs = ["x64"]
    elif expected_arch == "x86":
        archs = ["x86"]

    prefix_max = max(0, min(prefix_max, len(body)))
    failures: List[str] = []
    for arch in archs:
        lengths = candidate_decoder_lengths(arch)
        for payload_start in range(prefix_max + 1):
            for decoder_length in lengths:
                start = payload_start + decoder_length
                if start + 8 > len(body):
                    continue
                try:
                    decoded = decode_xor_payload(body[start:])
                    settings_offset, parsed = find_and_parse_settings(decoded)
                except Exception:
                    continue

                return AnalysisResult(
                    arch=arch,
                    payload_start=payload_start,
                    decoder_length=decoder_length,
                    settings_offset=settings_offset,
                    config=summarize_settings(parsed),
                )
        failures.append(f"{arch}: no valid decoder/settings match")

    raise StageProbeError("no decodable stage found (" + "; ".join(failures) + ")")


def candidate_decoder_lengths(arch: str) -> List[int]:
    if arch == "x64":
        return [X64_DECODER_LENGTH]
    if arch == "x86":
        return X86_DECODER_LENGTHS
    raise StageProbeError(f"invalid arch {arch!r}")


def decode_xor_payload(data: bytes) -> bytes:
    if len(data) < 8:
        raise StageProbeError("payload too short")

    nonce = struct.unpack_from("<I", data, 0)[0]
    encoded_length = struct.unpack_from("<I", data, 4)[0] ^ nonce
    if encoded_length == 0 or encoded_length % 4 != 0:
        raise StageProbeError(f"invalid encoded length {encoded_length}")
    if encoded_length > len(data) - 8:
        raise StageProbeError(
            f"encoded length {encoded_length} exceeds payload body {len(data) - 8}"
        )

    decoded = bytearray(encoded_length)
    offset = 8
    for i in range(0, encoded_length, 4):
        word = struct.unpack_from("<I", data, offset)[0]
        chunk = word ^ nonce
        struct.pack_into("<I", decoded, i, chunk)
        nonce = word
        offset += 4
    return bytes(decoded)


def find_and_parse_settings(decoded: bytes) -> Tuple[int, Dict[str, Dict[int, object]]]:
    prefix1 = bytes(
        [
            0x00 ^ OBFUSCATION_KEY,
            0x01 ^ OBFUSCATION_KEY,
            0x00 ^ OBFUSCATION_KEY,
            0x01 ^ OBFUSCATION_KEY,
            0x00 ^ OBFUSCATION_KEY,
            0x02 ^ OBFUSCATION_KEY,
        ]
    )
    prefix2 = bytes(
        [
            0x00 ^ OBFUSCATION_KEY,
            0x02 ^ OBFUSCATION_KEY,
            0x00 ^ OBFUSCATION_KEY,
            0x01 ^ OBFUSCATION_KEY,
            0x00 ^ OBFUSCATION_KEY,
            0x02 ^ OBFUSCATION_KEY,
        ]
    )

    limit = len(decoded) - SETTINGS_BUFFER_SIZE
    for offset in range(limit + 1):
        if not decoded.startswith(prefix1, offset):
            continue
        if not decoded.startswith(prefix2, offset + 8):
            continue
        settings_blob = bytes(b ^ OBFUSCATION_KEY for b in decoded[offset : offset + SETTINGS_BUFFER_SIZE])
        parsed = parse_settings(settings_blob)
        if looks_like_beacon_settings(parsed):
            return offset, parsed
    raise StageProbeError("settings block not found")


def parse_settings(blob: bytes) -> Dict[str, Dict[int, object]]:
    shorts: Dict[int, int] = {}
    ints: Dict[int, int] = {}
    data: Dict[int, bytes] = {}
    offset = 0

    while offset + 2 <= len(blob):
        index = struct.unpack_from(">H", blob, offset)[0]
        if index == 0:
            return {"shorts": shorts, "ints": ints, "data": data}
        if offset + 6 > len(blob):
            raise StageProbeError("settings entry header truncated")
        value_type = struct.unpack_from(">H", blob, offset + 2)[0]
        length = struct.unpack_from(">H", blob, offset + 4)[0]
        offset += 6
        if offset + length > len(blob):
            raise StageProbeError(f"invalid setting length index={index} length={length}")
        value = blob[offset : offset + length]
        offset += length

        if value_type == TYPE_SHORT:
            if len(value) != 2:
                raise StageProbeError(f"short setting {index} has len={len(value)}")
            shorts[index] = struct.unpack(">H", value)[0]
        elif value_type == TYPE_INT:
            if len(value) != 4:
                raise StageProbeError(f"int setting {index} has len={len(value)}")
            ints[index] = struct.unpack(">I", value)[0]
        elif value_type == TYPE_PTR:
            data[index] = value
        else:
            raise StageProbeError(f"unknown setting type={value_type} index={index}")

    raise StageProbeError("settings terminator not found")


def looks_like_beacon_settings(parsed: Dict[str, Dict[int, object]]) -> bool:
    shorts = parsed["shorts"]
    data = parsed["data"]
    domains = clean_string(data.get(SETTING_DOMAINS, b""))
    submit = clean_string(data.get(SETTING_SUBMITURI, b""))
    return (
        SETTING_PROTOCOL in shorts
        and SETTING_PORT in shorts
        and bool(domains or submit)
    )


def summarize_settings(parsed: Dict[str, Dict[int, object]]) -> ParsedStageConfig:
    shorts = parsed["shorts"]
    ints = parsed["ints"]
    data = parsed["data"]

    setting_ids = sorted(
        set(shorts.keys()) | set(ints.keys()) | set(data.keys())
    )
    host_header = clean_string(data.get(SETTING_HOST_HEADER, b"")).rstrip("\r\n").strip()
    return ParsedStageConfig(
        protocol=shorts.get(SETTING_PROTOCOL, 0),
        port=shorts.get(SETTING_PORT, 0),
        watermark=ints.get(SETTING_WATERMARK, 0),
        watermark_hash=clean_string(data.get(SETTING_WATERMARKHASH, b"")),
        submit_uri=clean_string(data.get(SETTING_SUBMITURI, b"")),
        host_header=host_header,
        user_agent=clean_string(data.get(SETTING_USERAGENT, b"")),
        verb_get=clean_string(data.get(SETTING_C2_VERB_GET, b"")),
        verb_post=clean_string(data.get(SETTING_C2_VERB_POST, b"")),
        domains=parse_domain_pairs(clean_string(data.get(SETTING_DOMAINS, b""))),
        setting_ids=setting_ids,
    )


def clean_string(raw: bytes) -> str:
    if not raw:
        return ""
    raw = raw.split(b"\x00", 1)[0]
    return raw.decode("latin1", errors="ignore").strip()


def parse_domain_pairs(raw: str) -> List[DomainPair]:
    if not raw:
        return []
    parts = [part.strip() for part in raw.split(",")]
    result: List[DomainPair] = []
    for i in range(0, len(parts) - 1, 2):
        if not parts[i] and not parts[i + 1]:
            continue
        result.append(DomainPair(parts[i], parts[i + 1]))
    return result


def generate_strict_checksum_path(target: int) -> str:
    for c1 in STRICT_ALPHABET:
        for c2 in STRICT_ALPHABET:
            for c3 in STRICT_ALPHABET:
                need = (target - ((ord(c1) + ord(c2) + ord(c3)) % 256) + 256) % 256
                char = chr(need)
                if char in STRICT_ALPHABET:
                    return "/" + c1 + c2 + c3 + char
    raise StageProbeError(f"no strict checksum path for {target}")


def load_profile_stager_paths(profile_path: Path) -> List[ProbePath]:
    text = profile_path.read_text(encoding="utf-8", errors="ignore")
    targets: List[ProbePath] = []
    values = extract_http_stager_values(text)
    uri_x86 = values.get("uri_x86", "")
    uri_x64 = values.get("uri_x64", "")
    if uri_x86:
        targets.append(ProbePath(normalize_path(uri_x86), "x86", "profile"))
    if uri_x64:
        targets.append(ProbePath(normalize_path(uri_x64), "x64", "profile"))
    return targets


def extract_http_stager_values(text: str) -> Dict[str, str]:
    values: Dict[str, str] = {}
    in_http_stager = False
    depth = 0

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        if not in_http_stager:
            if line.startswith("http-stager"):
                depth = line.count("{") - line.count("}")
                if depth > 0:
                    in_http_stager = True
            continue

        if line.startswith("set "):
            key, value = extract_set_pair(line)
            if key and value and key not in values:
                values[key] = value

        depth += line.count("{") - line.count("}")
        if depth <= 0:
            in_http_stager = False
            depth = 0

    return values


def extract_set_pair(line: str) -> Tuple[str, str]:
    parts = line.split('"')
    if len(parts) < 3:
        return "", ""
    prefix = parts[0].strip().split()
    if len(prefix) != 2 or prefix[0] != "set":
        return "", ""
    return prefix[1], parts[1]


def normalize_path(path: str) -> str:
    path = path.strip()
    if not path:
        return "/"
    if not path.startswith("/"):
        path = "/" + path
    return path


def save_raw_body(save_dir: Path, target: ProbePath, body: bytes) -> None:
    save_dir.mkdir(parents=True, exist_ok=True)
    name = target.path.strip("/").replace("/", "_") or "root"
    if target.arch_hint:
        name += "_" + target.arch_hint
    output = save_dir / f"{name}.bin"
    output.write_bytes(body)


def redact_scalar(value: object, placeholder: str = "<redacted>") -> str:
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    return placeholder


def redact_domain_pair(item: DomainPair) -> str:
    return "  - host=<redacted-host> uri=<redacted-uri>"


def print_stage_summary(result: AnalysisResult, redact: bool = False) -> None:
    probe_value = redact_path_value(result.probe_path) if redact else result.probe_path
    print(f"Probe: {probe_value}")
    if result.status:
        print(f"HTTP: {result.status}")
    print(f"Architecture: {result.arch}")
    print(f"Encoded payload start: {result.payload_start}")
    print(f"Decoder length: {result.decoder_length}")
    print(f"Settings offset: 0x{result.settings_offset:X}")
    if redact:
        print(f"Watermark: {redact_scalar(result.config.watermark)}")
    else:
        print(f"Watermark: {result.config.watermark}")
    if result.config.watermark_hash:
        value = redact_scalar(result.config.watermark_hash) if redact else result.config.watermark_hash
        print(f"Watermark Hash: {value}")
    if result.config.domains:
        print("Domains:")
        for item in result.config.domains:
            if redact:
                print(redact_domain_pair(item))
            else:
                print(f"  - host={item.host} uri={item.uri}")
    if result.config.submit_uri:
        value = redact_scalar(result.config.submit_uri, "<redacted-uri>") if redact else result.config.submit_uri
        print(f"POST URI: {value}")
    if result.config.host_header:
        value = redact_scalar(result.config.host_header, "<redacted-host-header>") if redact else result.config.host_header
        print(f"Host Header: {value}")
    if result.config.user_agent:
        value = redact_scalar(result.config.user_agent, "<redacted-user-agent>") if redact else result.config.user_agent
        print(f"User-Agent: {value}")
    if result.config.verb_get or result.config.verb_post:
        print(f"Verbs: GET={result.config.verb_get} POST={result.config.verb_post}")
    if redact:
        print("Protocol=<redacted> Port=<redacted>")
    else:
        print(f"Protocol={result.config.protocol} Port={result.config.port}")
    print(f"Parsed setting IDs: {result.config.setting_ids}")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        raise SystemExit(1)
