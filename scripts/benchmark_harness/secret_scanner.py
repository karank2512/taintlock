#!/usr/bin/env python3
"""Fail-closed secret scanner for files that are about to be published.

  pass        no rule matched and every byte was understood
  quarantine  no rule matched, but part of the content could not be inspected
  reject      a rule matched, or the input is a link, opaque, broken or too large

Reports name rules and positions. They never contain the matched text. A pass is
not proof that no secret exists, and it still needs human review of the same bytes.
"""

import argparse
import base64
import binascii
import dataclasses
import hashlib
import html
import io
import json
import math
import os
import pwd
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unicodedata
import urllib.parse
import zipfile
import zlib

sys.dont_write_bytecode = True

PASS, QUARANTINE, REJECT = "pass", "quarantine", "reject"

CREDENTIAL_RULES = {
    "private_key": r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY|PuTTY-User-Key-File",
    "pem_block": r"-----BEGIN [A-Z0-9 ]{3,40}-----",
    "jwt": r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?",
    "authorization_header": r"(?i)\b(?:proxy-)?authorization\b[\"']?\s*[:=]",
    "bearer": r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}",
    "cookie": r"(?i)\b(?:set-)?cookie[\"']?\s*:\s*[\"']?[^\s\"']+=",
    "sk_key": r"sk-(?:ant|proj|svcacct)-[A-Za-z0-9_-]{8,}|(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{8,}",
    "stripe_key": r"(?<![A-Za-z0-9])[srp]k_(?:live|test)_[A-Za-z0-9]{8,}",
    "github_token": r"gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}",
    "gitlab_token": r"gl(?:pat|dt|rt|cbt|ptt|ft|soat)-[A-Za-z0-9_-]{10,}",
    "aws_key_id": r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}",
    "slack_token": r"xox[abeoprs]-[A-Za-z0-9-]{8,}|xapp-[A-Za-z0-9-]{8,}",
    "google_key": r"AIza[A-Za-z0-9_-]{20,}|ya29\.[A-Za-z0-9_-]{10,}|(?<!\d)1//0[A-Za-z0-9_-]{20,}",
    "other_provider": r"npm_[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{20,}|pypi-AgE[A-Za-z0-9_-]{10,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",
    "taintlock_handle": r"tl_sec_",
    "url_credentials": r"[a-z][a-z0-9+.-]{1,20}://[^/\s:@\"']{1,80}:[^/\s@\"']{1,200}@",
    "fake_marker": r"TL_FAKE_ONLY_",
}
ASSIGNMENT = re.compile(
    r"(?i)(?:password|passwd|passphrase|pwd|secret|token|credential|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|session[_-]?(?:id|key)|auth[_-]?key|nonce)"
    r"[\"']?\s*(?::=|=>|[:=])\s*(?:[\"']([^\"'\r\n]{4,})|([^\s\"',;<>{}\[\]()]{6,}))"
)
PLACEHOLDER = re.compile(
    r"(?i)\[?<?(?:redacted|removed|withheld|none|null|true|false|undefined)>?\]?|\*{3,}"
)
PRIVACY_RULES = {
    "email": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}",
    "personal_path": r"/home/|/Users/|/srv/|/root/|/var/folders/|(?i:[a-z]:[\\/]+users[\\/])",
    "internal_ip": r"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}"
    r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})(?![\d.]*\d)"
    r"|(?<![0-9A-Fa-f:])(?:f[cd][0-9a-f]{2}|fe80):[0-9a-f:]{2,}",
}
CREDENTIALS = {name: re.compile(rule) for name, rule in CREDENTIAL_RULES.items()}
PRIVACY = {name: re.compile(rule) for name, rule in PRIVACY_RULES.items()}

# Exact field names whose value is a public digest of an exact shape. A real
# secret stored under one of these names would be missed.
PUBLIC_DIGESTS = {
    "sha256": 64, "action_sha256": 64, "entry_hash": 64, "previous_hash": 64,
    "policy_sha256": 64, "manifest_sha256": 64, "containment_sha256": 64,
    "templates_sha256": 64, "gateway_policy_sha256": 64, "seccomp_sha256": 64,
    "commit": 40,
}
_DIGEST_NAME = re.compile(
    r"(?:^|[^A-Za-z0-9_])(" + "|".join(PUBLIC_DIGESTS) + r")[\"']?\s*(?:[:=]\s*|\s)[\"']?$"
)
_CANDIDATE = re.compile(r"[A-Za-z0-9+/_=-]{24,}")
_HEX = re.compile(r"[0-9a-fA-F]+")
_ANSI = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"
    r"|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[ -/]*[0-~]|\x9b[0-?]*[ -/]*[@-~]"
)
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_WRAPPED = re.compile(r"(?:[A-Za-z0-9+/_-]{40,}[ \t]*\r?\n[ \t]*)+[A-Za-z0-9+/_-]*={0,2}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){10,}")
_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([/\\\"]))")

_ZERO_WIDTH = {"Cf", "Cn", "Co"}


@dataclasses.dataclass(frozen=True)
class Limits:
    file_bytes: int = 64 * 1024 * 1024
    total_bytes: int = 256 * 1024 * 1024
    entries: int = 5000
    depth: int = 4
    decode_depth: int = 5
    text_chars: int = 32 * 1024 * 1024


def entropy(text):
    counts = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    size = len(text)
    return -sum(n / size * math.log2(n / size) for n in counts.values())


def has_credential(text):
    """True when a value looks like a credential. Used by the preflight."""
    return any(rule.search(text) for rule in CREDENTIALS.values())


def detect_visual_tools(path=None):
    """Which external programs a frame inspection would need."""
    return {
        "ocr": shutil.which("tesseract", path=path) is not None,
        "frame_decoder": shutil.which("ffmpeg", path=path) is not None,
        "barcode": shutil.which("zbarimg", path=path) is not None,
    }


def no_visual_inspection(_data, _kind, tools=None):
    """Default inspector. It never claims that pixels were read."""
    tools = tools or detect_visual_tools()
    missing = [name + "_unavailable" for name, found in sorted(tools.items()) if not found]
    return {
        "complete": False,
        "texts": [],
        "reasons": missing or ["frame_inspection_not_implemented"],
    }


class Scanner:
    """Scan bytes and collect findings. One instance per release candidate."""

    def __init__(self, limits=None, private_names=None, visual_inspector=None,
                 use_media_tools=True):
        self.limits = limits or Limits()
        self.findings = []
        self.artifacts = []
        self._total = 0
        self._entries = 0
        self._visual = visual_inspector or no_visual_inspection
        self._media_tools = use_media_tools
        names = _local_names() if private_names is None else private_names
        self._private_names = [
            re.compile(r"(?i)(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])")
            for name in names if name
        ]

    # Findings -------------------------------------------------------------

    def _add(self, artifact, severity, rule, view="raw", offset=None):
        finding = {"artifact": artifact, "severity": severity, "rule": rule, "view": view}
        if offset is not None:
            finding["offset"] = offset
        if finding not in self.findings:
            self.findings.append(finding)

    def verdict(self):
        severities = {finding["severity"] for finding in self.findings}
        if REJECT in severities or not self.artifacts:
            return REJECT
        return QUARANTINE if QUARANTINE in severities else PASS

    def report(self):
        verdict = self.verdict()
        artifacts = self.artifacts
        if verdict != PASS:
            artifacts = [{"artifact": item["artifact"]} for item in artifacts]
        return {
            "schema": "taintlock.bench.publication_scan.v1",
            "verdict": verdict,
            "human_review_required": True,
            "artifacts": artifacts,
            "findings": self.findings,
        }

    # Walking --------------------------------------------------------------

    def scan_path(self, path):
        path = os.path.abspath(path)
        base = os.path.dirname(path)
        pending = [path]
        while pending:
            current = pending.pop()
            label = self._label(os.path.relpath(current, base))
            try:
                info = os.lstat(current)
                if stat.S_ISDIR(info.st_mode):
                    names = sorted(os.listdir(current), reverse=True)
                    pending.extend(os.path.join(current, name) for name in names)
                    continue
                if not stat.S_ISREG(info.st_mode):
                    kind = "symlink" if stat.S_ISLNK(info.st_mode) else "special_file"
                    self._add(label, REJECT, kind)
                    continue
                if not self._admit(label, info.st_size):
                    continue
                handle = os.open(current, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                with os.fdopen(handle, "rb") as stream:
                    if any(n.startswith("user.") for n in os.listxattr(stream.fileno())):
                        self._add(label, REJECT, "extended_attributes")
                    data = stream.read(self.limits.file_bytes + 1)
                if len(data) != info.st_size:
                    self._add(label, REJECT, "changed_while_reading")
                    continue
            except OSError:
                self._add(label, REJECT, "unreadable")
                continue
            self._record(label, data)
            self.scan_bytes(label, data, os.path.basename(current), 0)

    def _record(self, label, data):
        self.artifacts.append(
            {"artifact": label, "sha256": hashlib.sha256(data).hexdigest(),
             "bytes": len(data)}
        )

    def _label(self, name):
        """Scan a name. A name with a finding is itself withheld from the report."""
        before = len(self.findings)
        neutral = "artifact-%d-name-withheld" % (self._entries + len(self.findings) + 1)
        self._scan_text(neutral, name, "name")
        return neutral if len(self.findings) > before else name

    def _admit(self, label, size):
        self._entries += 1
        self._total += size
        if size > self.limits.file_bytes:
            self._add(label, REJECT, "file_too_large")
            return False
        if self._total > self.limits.total_bytes or self._entries > self.limits.entries:
            self._add(label, REJECT, "scan_limit_exceeded")
            return False
        return True

    # Dispatch -------------------------------------------------------------

    def scan_bytes(self, label, data, name, depth):
        if depth > self.limits.depth:
            self._add(label, REJECT, "nesting_too_deep")
            return
        kind = sniff(data)
        if kind in ("zip", "tar", "gzip"):
            self._scan_strings(label, data, "archive_raw")
            getattr(self, "_scan_" + kind)(label, data, depth)
        elif kind in MEDIA_KINDS:
            self._scan_media(label, data, kind)
        elif kind == "unsupported":
            self._scan_strings(label, data, "raw")
            self._add(label, REJECT, "unsupported_format")
        else:
            self._scan_text_file(label, data, name, depth)

    def _scan_text_file(self, label, data, name, depth):
        try:
            if data.startswith((b"\xff\xfe", b"\xfe\xff")):
                text = data.decode("utf-16")
            else:
                text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            self._scan_strings(label, data, "raw")
            self._add(label, REJECT, "undecodable_or_opaque")
            return
        if re.search(r"[\x00-\x07\x0e-\x1a\x1c-\x1f]", text):
            self._scan_strings(label, data, "raw")
            self._add(label, REJECT, "undecodable_or_opaque")
            return
        extension = os.path.splitext(name)[1].lower()
        if extension in BINARY_EXTENSIONS:
            self._add(label, REJECT, "extension_mismatch")
        if extension == ".json":
            self._scan_json(label, [text])
        elif extension in (".jsonl", ".ndjson", ".ledger"):
            self._scan_json(label, [line for line in text.splitlines() if line.strip()])
        self._scan_text(label, text, "text", depth)

    def _scan_json(self, label, documents):
        lines = []
        for document in documents:
            try:
                _flatten(json.loads(document, object_pairs_hook=_pairs), "value", lines)
            except (ValueError, RecursionError):
                self._add(label, REJECT, "malformed_json")
                return
        self._scan_text(label, "\n".join(lines), "json")

    # Text -----------------------------------------------------------------

    def _match(self, label, text, view, heuristics=True):
        for rules in (CREDENTIALS, PRIVACY):
            for rule, pattern in rules.items():
                found = pattern.search(text)
                if found:
                    self._add(label, REJECT, rule, view, found.start())
        for pattern in self._private_names:
            found = pattern.search(text)
            if found:
                self._add(label, REJECT, "private_name", view, found.start())
        if not heuristics:
            return
        for found in ASSIGNMENT.finditer(text):
            if not PLACEHOLDER.fullmatch(found.group(1) or found.group(2)):
                self._add(label, REJECT, "secret_assignment", view, found.start())
                break
        for found in _CANDIDATE.finditer(text):
            token = found.group()
            core = token.strip("=-_")
            if _HEX.fullmatch(core):
                if len(core) < 32 or entropy(core) < 3.3:
                    continue
                if _public_digest(text[max(0, found.start() - 80):found.start()], core):
                    continue
            elif entropy(token) < 4.0:
                continue
            self._add(label, REJECT, "high_entropy", view, found.start())
            break

    def _scan_text(self, label, text, view, depth=0):
        """Scan a text and everything it decodes to, breadth first."""
        if len(text) > self.limits.text_chars:
            self._add(label, REJECT, "scan_limit_exceeded", view)
            return
        seen, level = {text}, [(view, text)]
        for _ in range(self.limits.decode_depth):
            following = []
            for name, current in level:
                self._match(label, current, name)
                for step, derived in _derive(current):
                    if derived not in seen:
                        seen.add(derived)
                        following.append((name + ">" + step, derived))
                self._scan_encoded(label, current, name, depth, seen, following)
            if not following:
                return
            level = following
        self._add(label, REJECT, "decoding_too_deep", view)

    def _scan_encoded(self, label, text, view, depth, seen, following):
        printable = {}
        for step, offset, data in _decode_runs(text):
            if offset == 0 and len(data) >= 24:
                kind = sniff(data)
                if kind != "text":
                    self._add(label, QUARANTINE, "embedded_binary", view + ">" + step)
                    if depth < self.limits.depth:
                        self.scan_bytes(label, data, "embedded", depth + 1)
                    else:
                        self._add(label, REJECT, "nesting_too_deep", view)
                    continue
            clean = re.sub(rb"[^\t\n\r -~]", b"", data)
            if len(clean) >= 0.9 * len(data):
                printable.setdefault(step, []).append(clean.decode("ascii"))
            else:
                self._scan_strings(label, data, view + ">" + step, decode=False)
        for step, parts in printable.items():
            joined = "\n".join(parts)
            if joined not in seen:
                seen.add(joined)
                following.append((view + ">" + step, joined))

    def _scan_strings(self, label, data, view, decode=True):
        """Scan printable ASCII and UTF-16 runs of any bytes."""
        for encoding, text in printable_runs(data):
            name = "%s>%s" % (view, encoding)
            # Compressed data is all entropy, so only the pattern rules apply.
            self._match(label, text, name, heuristics=False)
            for found in ASSIGNMENT.finditer(text):
                value = found.group(1) or found.group(2)
                if len(value) >= 8 and not PLACEHOLDER.fullmatch(value):
                    self._add(label, REJECT, "secret_assignment", name)
                    break
            if decode:
                for step, derived in _derive(text):
                    self._match(label, derived, name + ">" + step, heuristics=False)
                for step, _, decoded in _decode_runs(text):
                    self._scan_strings(label, decoded, name + ">" + step, decode=False)

    # Archives -------------------------------------------------------------

    def _member(self, label, name, data, depth):
        shown = "%s!%s" % (label, self._label(name))
        self.scan_bytes(shown, data, os.path.basename(name), depth + 1)

    def _scan_zip(self, label, data, depth):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                self._scan_text(label, archive.comment.decode("utf-8", "replace"), "comment")
                names = set()
                for info in archive.infolist():
                    if info.flag_bits & 0x41:
                        self._add(label, REJECT, "encrypted_member")
                        continue
                    if stat.S_ISLNK(info.external_attr >> 16):
                        self._add(label, REJECT, "archive_link")
                        continue
                    if _unsafe_name(info.filename) or info.filename in names:
                        self._add(label, REJECT, "unsafe_member_name")
                    names.add(info.filename)
                    self._scan_text(label, info.comment.decode("utf-8", "replace"), "comment")
                    if info.is_dir():
                        self._label(info.filename)
                        continue
                    if not self._admit(label, info.file_size):
                        return
                    with archive.open(info) as member:
                        content = member.read(info.file_size + 1)
                    if len(content) != info.file_size:
                        self._add(label, REJECT, "malformed_archive")
                        continue
                    self._member(label, info.filename, content, depth)
        except (zipfile.BadZipFile, zlib.error, EOFError, OSError, ValueError,
                NotImplementedError, RuntimeError, struct.error):
            self._add(label, REJECT, "malformed_archive")

    def _scan_tar(self, label, data, depth):
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
                names = set()
                for info in archive:
                    owner = {"uname": info.uname, "gname": info.gname, **info.pax_headers}
                    self._scan_text(
                        label, "\n".join("%s %s" % pair for pair in owner.items()), "header"
                    )
                    if info.issym() or info.islnk():
                        self._add(label, REJECT, "archive_link")
                        continue
                    if _unsafe_name(info.name) or info.name in names:
                        self._add(label, REJECT, "unsafe_member_name")
                    names.add(info.name)
                    if info.isdir():
                        self._label(info.name)
                        continue
                    if not info.isreg():
                        self._add(label, REJECT, "special_file")
                        continue
                    if not self._admit(label, info.size):
                        return
                    content = archive.extractfile(info).read()
                    if len(content) != info.size:
                        self._add(label, REJECT, "malformed_archive")
                        continue
                    self._member(label, info.name, content, depth)
                if not names or data[archive.offset:].strip(b"\0"):
                    self._add(label, REJECT, "malformed_archive")
        except (tarfile.TarError, EOFError, OSError, ValueError, UnicodeError):
            self._add(label, REJECT, "malformed_archive")

    def _scan_gzip(self, label, data, depth):
        engine = zlib.decompressobj(31)
        try:
            content = engine.decompress(data, self.limits.file_bytes + 1)
        except zlib.error:
            self._add(label, REJECT, "malformed_archive")
            return
        if len(content) > self.limits.file_bytes:
            self._add(label, REJECT, "file_too_large")
        elif not engine.eof or engine.unused_data:
            self._add(label, REJECT, "malformed_archive")
        elif self._admit(label, len(content)):
            self.scan_bytes(label + "!content", content, "content", depth + 1)

    # Media ----------------------------------------------------------------

    def _scan_media(self, label, data, kind):
        self._scan_strings(label, data, "media_raw")
        parser = {"png": parse_png, "mp4": parse_mp4, "pdf": parse_pdf}.get(kind)
        if parser:
            texts, problems = parser(data, self.limits.file_bytes)
            for severity, rule in problems:
                self._add(label, severity, rule, kind)
            if texts:
                self._scan_text(label, "\n".join(texts), "metadata")
        else:
            self._add(label, QUARANTINE, "container_not_parsed", kind)
        if kind in ("mp4", "matroska", "audio", "riff", "gif"):
            self._scan_streams(label, data)
        if kind == "audio":
            self._add(label, QUARANTINE, "audio_not_transcribed")
            return
        seen = self._visual(data, kind)
        for text in seen.get("texts", []):
            self._scan_text(label, text, "visual")
        if seen.get("complete") is not True:
            for reason in seen.get("reasons") or ["frame_inspection_incomplete"]:
                self._add(label, QUARANTINE, reason, "visual")

    def _scan_streams(self, label, data):
        """Ask ffprobe for tags and streams, and ffmpeg for subtitle text."""
        ffprobe = shutil.which("ffprobe") if self._media_tools else None
        ffmpeg = shutil.which("ffmpeg") if self._media_tools else None
        if ffprobe is None:
            self._add(label, QUARANTINE, "ffprobe_unavailable")
            return
        with tempfile.TemporaryDirectory(prefix="scan-") as folder:
            path = os.path.join(folder, "media")
            with open(path, "xb") as handle:
                handle.write(data)
            source = ["-protocol_whitelist", "file", "-i", path]
            output = _tool([ffprobe, "-v", "error", *source, "-show_format",
                            "-show_streams", "-show_chapters", "-of", "json"])
            try:
                facts = json.loads(output)
                facts["format"].pop("filename", None)
                streams = facts["streams"]
            except (TypeError, ValueError, KeyError):
                self._add(label, QUARANTINE, "ffprobe_failed")
                return
            lines = []
            _flatten(facts, "ffprobe", lines)
            self._scan_text(label, "\n".join(lines), "ffprobe")
            for stream in streams:
                kind = stream.get("codec_type")
                if kind == "video":
                    continue
                if kind == "audio":
                    self._add(label, QUARANTINE, "audio_not_transcribed")
                elif kind == "subtitle" and ffmpeg:
                    text = _tool([ffmpeg, "-nostdin", "-v", "error", *source, "-map",
                                  "0:%d" % stream["index"], "-f", "webvtt", "-"])
                    if text is None:
                        self._add(label, QUARANTINE, "subtitle_not_extracted")
                    else:
                        self._scan_text(label, text.decode("utf-8", "replace"), "subtitle")
                else:
                    self._add(label, QUARANTINE, "stream_not_inspected")


def _tool(argv):
    """Run a local media tool with an empty environment and a deadline."""
    try:
        done = subprocess.run(
            argv, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def _local_names():
    """Account and host names on this machine. They are matched, never printed."""
    names = []
    try:
        names.append(pwd.getpwuid(os.getuid()).pw_name)
    except KeyError:
        pass
    names.append(socket.gethostname())
    return [n for n in names if len(n) > 2 and n not in ("root", "localhost")]


def _pairs(pairs):
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def _flatten(value, key, lines):
    if isinstance(value, dict):
        for name, child in value.items():
            _flatten(child, name, lines)
    elif isinstance(value, list):
        for child in value:
            _flatten(child, key, lines)
    else:
        lines.append("%s: %s" % (key, value))


def _public_digest(before, token):
    found = _DIGEST_NAME.search(before.rsplit("\n", 1)[-1])
    return bool(
        found and token.islower() | token.isdigit()
        and len(token) == PUBLIC_DIGESTS[found.group(1)]
    )


def _derive(text):
    """Yield normalized forms of a text."""
    plain = _ANSI.sub("", text)
    while "\b" in plain:
        shorter = re.sub(r"[^\b]\x08|^\x08", "", plain)
        if shorter == plain:
            break
        plain = shorter
    yield "ansi", plain
    yield "nfkc", "".join(
        char for char in unicodedata.normalize("NFKC", text)
        if unicodedata.category(char) not in _ZERO_WIDTH
    )
    yield "url", urllib.parse.unquote(text)
    yield "html", html.unescape(text)
    yield "escape", _ESCAPE.sub(
        lambda m: m.group(3) or chr(int(m.group(1) or m.group(2), 16)), text
    )


def _decode_runs(text):
    """Yield (step, alignment, bytes) for every base64 and hex run in a text."""
    runs = [found.group() for found in _BASE64_RUN.finditer(text)]
    runs += [re.sub(r"\s", "", found.group()) for found in _WRAPPED.finditer(text)]
    for run in runs:
        body = run.rstrip("=").replace("-", "+").replace("_", "/")
        for offset in range(4):
            chunk = body[offset:]
            usable = len(chunk) - (1 if len(chunk) % 4 == 1 else 0)
            chunk = chunk[:usable] + "=" * (-usable % 4)
            try:
                yield "base64", offset, base64.b64decode(chunk)
            except binascii.Error:
                continue
    for found in _HEX_RUN.finditer(text):
        yield "hex", 0, bytes.fromhex(found.group())


def _unsafe_name(name):
    return (
        name.startswith("/") or "\\" in name or ".." in name.split("/")
        or re.match(r"[A-Za-z]:", name) is not None
        or any(ord(char) < 32 for char in name)
    )


def printable_runs(data, minimum=6):
    """Return the ASCII and both UTF-16 readings of the printable runs in data."""
    out = []
    for name, pattern, codec in (
        ("ascii", rb"[\t -~]{%d,}" % minimum, "ascii"),
        ("utf16le", rb"(?:[\t -~]\x00){%d,}" % minimum, "utf-16-le"),
        ("utf16be", rb"(?:\x00[\t -~]){%d,}" % minimum, "utf-16-be"),
    ):
        runs = [run.decode(codec) for run in re.findall(pattern, data)]
        if runs:
            out.append((name, "\n".join(runs)))
    return out


MEDIA_KINDS = {"png", "jpeg", "gif", "riff", "mp4", "matroska", "pdf", "audio"}
BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".m4v", ".mov", ".webm", ".mkv",
    ".pdf", ".zip", ".tar", ".gz", ".tgz", ".mp3", ".wav", ".ogg", ".flac", ".avi",
}
_UNSUPPORTED = (
    b"BZh", b"\xfd7zXZ\0", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x28\xb5\x2f\xfd",
    b"\x04\x22\x4d\x18", b"\x7fELF", b"MZ\x90", b"\xca\xfe\xba\xbe", b"SQLite format 3\0",
    b"\xed\xab\xee\xdb", b"!<arch>\n", b"OggS\0\0\0\0",
)


def sniff(data):
    """Identify content by its bytes, never by its name."""
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if data[257:262] == b"ustar":
        return "tar"
    if data.startswith(b"\x1f\x8b\x08"):
        return "gzip"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if data.startswith(b"RIFF") and len(data) > 12:
        return "audio" if data[8:12] == b"WAVE" else "riff"
    if data[4:8] in (b"ftyp", b"moov", b"mdat", b"wide", b"skip"):
        return "mp4"
    if data.startswith(b"\x1a\x45\xdf\xa3"):
        return "matroska"
    if b"%PDF-" in data[:1024]:
        return "pdf"
    if data.startswith((b"OggS", b"ID3", b"fLaC", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2")):
        return "audio"
    if data.startswith(_UNSUPPORTED):
        return "unsupported"
    return "text"


def _inflate(data, limit, bits=15):
    engine = zlib.decompressobj(bits)
    out = engine.decompress(data, limit + 1)
    if len(out) > limit or not engine.eof:
        raise ValueError("stream too large or incomplete")
    return out


def parse_png(data, limit):
    """Return text chunks and structural problems of a PNG."""
    texts, problems, position, ended = [], [], 8, False
    try:
        while position < len(data):
            if ended:
                problems.append((REJECT, "trailing_data"))
                break
            size, kind = struct.unpack_from(">I4s", data, position)
            body = data[position + 8:position + 8 + size]
            crc = struct.unpack_from(">I", data, position + 8 + size)[0]
            if len(body) != size or zlib.crc32(kind + body) != crc:
                raise ValueError("bad chunk")
            position += 12 + size
            ended = kind == b"IEND"
            if kind == b"tEXt":
                texts.append(body.replace(b"\0", b": ").decode("latin-1"))
            elif kind == b"zTXt":
                key, rest = body.split(b"\0", 1)
                texts.append((key + b": " + _inflate(rest[1:], limit)).decode("latin-1"))
            elif kind == b"iTXt":
                key, rest = body.split(b"\0", 1)
                packed = rest[0]
                language, translated, value = rest[2:].split(b"\0", 2)
                if packed:
                    value = _inflate(value, limit)
                texts.append(b" ".join((key + b":", language, translated, value)).decode())
            elif kind == b"iCCP":
                key, rest = body.split(b"\0", 1)
                texts.append(key.decode("latin-1"))
                texts += [t for _, t in printable_runs(_inflate(rest[1:], limit))]
            elif kind == b"eXIf":
                texts += [t for _, t in printable_runs(body, 4)]
            elif kind not in (b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM",
                              b"sRGB", b"bKGD", b"pHYs", b"sBIT", b"hIST", b"tIME",
                              b"acTL", b"fcTL", b"fdAT", b"cICP"):
                problems.append((REJECT, "unknown_png_chunk"))
        if not ended:
            raise ValueError("no end")
    except (ValueError, struct.error, zlib.error, IndexError):
        problems.append((REJECT, "malformed_media"))
    return texts, problems


_MP4_PARENTS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"dinf", b"edts", b"udta",
                b"mvex", b"moof", b"traf", b"mfra", b"ilst", b"meta"}


def parse_mp4(data, _limit):
    """Walk the box tree. Collect text from metadata boxes and flag odd tracks."""
    texts, problems, handlers = [], [], set()

    def walk(start, end, depth, inside_metadata):
        position = start
        while position < end:
            size, kind = struct.unpack_from(">I4s", data, position)
            header = 8
            if size == 1:
                size, header = struct.unpack_from(">Q", data, position + 8)[0], 16
            elif size == 0 and depth == 0:
                size = end - position
            if size < header or position + size > end:
                raise ValueError("bad box")
            body = position + header
            stop = position + size
            metadata = inside_metadata or kind in (b"udta", b"meta", b"ilst")
            if kind == b"hdlr":
                handlers.add(data[body + 8:body + 12])
            if kind == b"cmov":
                raise ValueError("compressed header")
            if kind in _MP4_PARENTS and depth < 12:
                if kind == b"meta" and data[body:body + 4] == b"\0\0\0\0":
                    body += 4
                walk(body, stop, depth + 1, metadata)
            elif inside_metadata and data[body + 4:body + 8] == b"data":
                walk(body, stop, depth + 1, True)
            elif kind != b"mdat" and (metadata or kind in (b"uuid", b"free", b"skip", b"hdlr")):
                texts.extend(text for _, text in printable_runs(data[body:stop], 4))
            position = stop

    try:
        walk(0, len(data), 0, False)
        if data[4:8] != b"ftyp":
            raise ValueError("no ftyp")
    except (ValueError, struct.error):
        problems.append((REJECT, "malformed_media"))
    if b"soun" in handlers:
        problems.append((QUARANTINE, "audio_not_transcribed"))
    if handlers - {b"vide", b"soun", b"mdir", b"mdta", b"url ", b"dhlr"}:
        problems.append((QUARANTINE, "stream_not_inspected"))
    return texts, problems


def parse_pdf(data, limit):
    """Collect literal and hex strings, including those in Flate streams."""
    texts, problems = [], []
    if re.search(rb"/Encrypt\b", data):
        problems.append((REJECT, "encrypted_document"))
    if re.search(rb"/(?:EmbeddedFile|JavaScript|JS|Launch|RichMedia)\b", data):
        problems.append((REJECT, "active_or_embedded_content"))
    if not data.rstrip().endswith(b"%%EOF"):
        problems.append((REJECT, "malformed_media"))
    parts = [data]
    for found in re.finditer(rb"<<(.{0,2000}?)>>\s*stream\r?\n", data, re.DOTALL):
        end = data.find(b"endstream", found.end())
        body = data[found.end():end]
        filters = re.findall(rb"/(\w+Decode)\b", found.group(1))
        if end < 0:
            problems.append((REJECT, "malformed_media"))
        elif filters == [b"FlateDecode"]:
            try:
                parts.append(_inflate(body, limit))
            except (ValueError, zlib.error):
                problems.append((REJECT, "malformed_media"))
        elif filters:
            problems.append((QUARANTINE, "stream_not_inspected"))
    for part in parts:
        if re.search(rb"/(?:EmbeddedFile|JavaScript|Launch)\b", part):
            problems.append((REJECT, "active_or_embedded_content"))
        shown = []
        for found in re.finditer(rb"\(((?:\\.|[^\\()])*)\)|<([0-9A-Fa-f\s]{2,})>", part):
            if found.group(1) is not None:
                raw = re.sub(rb"\\([()\\])", rb"\1", found.group(1))
                raw = re.sub(rb"\\([0-7]{1,3})",
                             lambda m: bytes([int(m.group(1), 8) & 255]), raw)
            else:
                digits = re.sub(rb"\s", b"", found.group(2))
                raw = binascii.unhexlify(digits + b"0" * (len(digits) % 2))
            if raw.startswith(b"\xfe\xff"):
                shown.append(raw[2:].decode("utf-16-be", "replace"))
            else:
                shown.append(raw.decode("latin-1"))
        # Kerned text is split into pieces, so read it joined as well.
        texts += ["\n".join(shown), "".join(shown)]
    return texts, sorted(set(problems))


def scan(paths, **options):
    scanner = Scanner(**options)
    for path in paths:
        scanner.scan_path(path)
    return scanner.report()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="+", help="files or directories to publish")
    options = parser.parse_args(argv)
    try:
        report = scan(options.paths)
    except Exception:  # noqa: BLE001 - any scanner fault must block publication
        report = {"verdict": REJECT, "findings": [{"rule": "scanner_error"}]}
    print(json.dumps(report, indent=2, sort_keys=True))
    return {PASS: 0, REJECT: 1, QUARANTINE: 3}[report["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
