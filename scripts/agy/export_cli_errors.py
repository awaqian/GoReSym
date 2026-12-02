#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read-only CLI conversation error exporter and redactor for Antigravity CLI (`agy`).

Ported from Fanch-hui/agy-lab (MIT License, commit c935d28863304d93ded07459263477c57fdd2a0e):
  - lab/cli-error-proto.cjs
  - lab/cli-error-records.cjs
  - lab/error-report.cjs
  - lab/cli-errors.cjs
  - lab/cli-export-options.cjs

Uses Python 3.10+ standard library only (`sqlite3` read-only URI mode, WAL-safe).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import urllib.parse

DEFAULT_RETENTION_DAYS = 7
DEFAULT_MAX_RECORDS = 500
MAX_INPUT_CHARS = 32_768
MAX_TEXT_CHARS = 6_000
REDACTED = "[redacted]"
REDACTED_RAW = "[raw content redacted]"
REDACTED_URL = "[redacted-url]"
TRUNCATED = "[truncated]"

CONVERSATION_ID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
ERROR_CODE_RE = re.compile(r"^[\w.:-]{1,64}$")
REQUEST_ID_RE = re.compile(r"^[\w.:-]{1,128}$")
ISO_TIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)

RAW_DUMP_RE = re.compile(
    r"\b(?:raw[-_ ]+(?:request|response)(?:[-_ ]+(?:headers|body|payload))?"
    r"|(?:request|response)[-_ ]+(?:headers|body|payload))\s*[:=]"
    r"|\b(?P<parameter>(?:tool[-_ ]+(?:result|output)|prompt|messages|contents|input)\s*[:=])\s*[\"'{\[]"
    r"|<(?:!doctype\s+html|html|head|body)\b"
    r'|\{\s*"[^"\r\n]{1,128}"\s*:',
    re.IGNORECASE,
)
URL_RE = re.compile(r"https?://(?:\[[\da-fA-F:.]+\]|[^\s<>\"'()\[\]{}])+", re.IGNORECASE)
COOKIE_RE = re.compile(r"(\b(?:cookie|set-cookie)\b[\"']?[ \t]*[:=][ \t]*)[^\n]*", re.IGNORECASE)
AUTH_SCHEME_RE = re.compile(
    r"\b(?:Bearer[ \t]+(?!\[redacted\])[A-Za-z0-9._~+/=-]{8,}"
    r"|Basic[ \t]+(?!\[redacted\])[A-Za-z0-9+/=]{12,})(?=$|[\s,;)\]}>\"'])",
    re.IGNORECASE,
)
SECRET_KV_RE = re.compile(
    r"(\b(?:proxy[-_ ]?authorization|authorization"
    r"|(?:(?:x[-_])?(?:goog[-_]|openai[-_]|anthropic[-_])?)api[-_ ]?key(?: provided)?"
    r"|(?:access|refresh|id|oauth|bearer)[-_ ]?token|client[-_ ]?secret|password|passwd)"
    r"\b\]?[\"']?[ \t]*(?:[:=][ \t]*|\bis[ \t]+))"
    r"(?:(?:Bearer|Basic)[ \t]+)?"
    r"(?!\[redacted\])(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;)\]}>]+)",
    re.IGNORECASE,
)
TOKEN_RE = re.compile(
    r"\b(?:"
    r"sk-[\w-]{8,}"
    r"|(?:gsk_|sess-|xai-)[\w-]{8,}"
    r"|(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|ya29\.[\w.-]{8,}"
    r"|AIza[\w-]{20,}"
    r"|1//[\w-]{8,}"
    r"|eyJ[\w-]{4,}\.eyJ[\w-]{4,}\.[\w-]{4,}"
    r")\b"
)
EMAIL_RE = re.compile(r"(?<![\w.%+-])[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
FRAC_RE = re.compile(r"\.(\d+)")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


# ---------------------------------------------------------------------------
# Protobuf wire decoder (zero external dependencies)
# ---------------------------------------------------------------------------

def read_fields(data: bytes | bytearray | memoryview | None) -> dict[int, int | bytes]:
    """Decode top-level protobuf wire fields into a mapping of field_number -> int | bytes."""
    fields: dict[int, int | bytes] = {}
    if data is None:
        return fields
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError("Invalid CLI conversation protobuf field buffer type.")
    if not data:
        return fields
    mv = memoryview(data)
    offset = 0
    length = len(mv)

    def read_varint() -> int:
        nonlocal offset
        value = 0
        shift = 0
        while offset < length and shift < 64:
            byte = mv[offset]
            offset += 1
            if shift == 63 and byte > 1:
                raise ValueError("Protobuf varint exceeds 64 bits.")
            value |= (byte & 0x7F) << shift
            if byte < 128:
                return value
            shift += 7
        raise ValueError("Invalid protobuf varint in CLI conversation database.")

    while offset < length:
        tag = read_varint()
        field_no = tag >> 3
        wire_type = tag & 0x7
        if field_no <= 0 or field_no > 0x1FFFFFFF:
            raise ValueError("Invalid protobuf field number in CLI conversation database.")
        if wire_type == 0:
            fields[field_no] = read_varint()
        elif wire_type == 2:
            size = read_varint()
            if size < 0 or size > length - offset:
                raise ValueError("Truncated protobuf length-delimited field.")
            fields[field_no] = bytes(mv[offset : offset + size])
            offset += size
        elif wire_type == 1:
            if offset + 8 > length:
                raise ValueError("Truncated protobuf 64-bit field.")
            offset += 8
        elif wire_type == 5:
            if offset + 4 > length:
                raise ValueError("Truncated protobuf 32-bit field.")
            offset += 4
        else:
            raise ValueError(f"Unsupported protobuf wire type {wire_type}.")
    return fields


def field_text(fields: dict[int, int | bytes], field_no: int) -> str | None:
    val = fields.get(field_no)
    if isinstance(val, bytes) and val:
        return val.decode("utf-8", errors="replace")
    return None


def _sign_extend_64(value: int) -> int:
    return value - (1 << 64) if value >= (1 << 63) else value


def decode_timestamp_ms(data: bytes | int | None) -> int | None:
    if data is None:
        return None
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError("Invalid protobuf Timestamp field type.")
    if not data:
        return None
    fields = read_fields(data)
    if 1 not in fields and 2 not in fields:
        return None
    seconds = fields.get(1, 0)
    nanos = fields.get(2, 0)
    if not isinstance(seconds, int) or not isinstance(nanos, int):
        raise ValueError("Invalid protobuf Timestamp format in CLI step metadata.")
    seconds = _sign_extend_64(seconds)
    nanos = _sign_extend_64(nanos)
    if abs(nanos) >= 1_000_000_000:
        raise ValueError("Protobuf Timestamp nanos out of range.")
    nanos_ms = nanos // 1_000_000 if nanos >= 0 else -((-nanos) // 1_000_000)
    return seconds * 1000 + nanos_ms


def decode_step_metadata(data: bytes | None) -> dict[str, object]:
    fields = read_fields(data)
    # CortexStepMetadata timestamps: completed_at (8), finished_generating_at (7), created_at (1).
    time_ms = decode_timestamp_ms(fields.get(8))
    if time_ms is None:
        time_ms = decode_timestamp_ms(fields.get(7))
    if time_ms is None:
        time_ms = decode_timestamp_ms(fields.get(1))
    model_raw = fields.get(24)
    model_fields = read_fields(model_raw) if isinstance(model_raw, bytes) else {}
    ref_raw = fields.get(20)
    ref_fields = read_fields(ref_raw) if isinstance(ref_raw, bytes) else {}
    return {
        "time_ms": time_ms,
        "model": field_text(model_fields, 8) or field_text(model_fields, 20),
        "trajectory_id": field_text(ref_fields, 1),
    }


def decode_error_details(
    error_details_blob: bytes | None,
    step_payload_blob: bytes | None,
) -> dict[str, object] | None:
    blob = error_details_blob
    if not blob and step_payload_blob:
        payload_fields = read_fields(step_payload_blob)
        err_msg_raw = payload_fields.get(24)  # error_message (24) -> error (3)
        if isinstance(err_msg_raw, bytes):
            err_msg_fields = read_fields(err_msg_raw)
            err_inner = err_msg_fields.get(3)
            if isinstance(err_inner, bytes):
                blob = err_inner
    if not blob:
        return None
    fields = read_fields(blob)  # CortexErrorDetails
    if fields.get(4) == 1:  # is_benign
        return None
    code = fields.get(7)
    return {
        "error_id": field_text(fields, 6),
        "error_code": _sign_extend_64(code) if isinstance(code, int) else None,
        "user_error_message": field_text(fields, 1),
        "short_error": field_text(fields, 2) or field_text(fields, 9),
        "full_error": field_text(fields, 3),
    }


def decode_trajectory_parents(data: bytes | None) -> tuple[str | None, str | None]:
    fields = read_fields(data)  # TrajectoryMetadata
    return field_text(fields, 5), field_text(fields, 6)


# ---------------------------------------------------------------------------
# Redaction & report formatting
# ---------------------------------------------------------------------------

def _redact_url(match: re.Match[str]) -> str:
    raw = match.group(0)
    try:
        parsed = urllib.parse.urlsplit(raw)
        if not parsed.scheme or not parsed.netloc:
            return REDACTED_URL
        hostport = parsed.netloc.rsplit("@", 1)[-1]
        if not hostport:
            return REDACTED_URL
        return f"{parsed.scheme.lower()}://{hostport}{parsed.path}"
    except ValueError:
        return REDACTED_URL


def _redact_summary(value: str) -> str:
    text = value.strip()
    text = URL_RE.sub(_redact_url, text)
    text = COOKIE_RE.sub(lambda m: m.group(1) + REDACTED, text)
    text = SECRET_KV_RE.sub(lambda m: m.group(1) + REDACTED, text)
    text = AUTH_SCHEME_RE.sub(REDACTED, text)
    text = TOKEN_RE.sub(REDACTED, text)
    if "@" in text:
        text = EMAIL_RE.sub(REDACTED, text)
    return text


def _split_error_text(value: str) -> tuple[str, str]:
    clipped = value[:MAX_INPUT_CHARS].replace("\r\n", "\n").replace("\r", "\n")
    clipped = CONTROL_CHARS_RE.sub("", clipped)
    dump = RAW_DUMP_RE.search(clipped)
    if not dump:
        return _redact_summary(clipped), ""
    param = dump.group("parameter") or ""
    summary = _redact_summary(clipped[: dump.start() + len(param)])
    return summary, clipped[dump.start() :]


def _diagnostic_tag(value: object, pattern: re.Pattern[str]) -> str:
    if isinstance(value, bool):
        return ""
    tag = str(value) if isinstance(value, int) else value
    if not isinstance(tag, str) or not pattern.match(tag):
        return ""
    return tag if _redact_summary(tag) == tag else ""


def _format_fields(fields: list[tuple[str, str]]) -> list[str]:
    return [f"{label}: {val}" for label, val in fields if val]


def _envelope_details(dump: str) -> list[str]:
    if not dump.startswith("{"):
        return []
    try:
        payload = json.loads(dump)
    except ValueError:
        return []
    if not isinstance(payload, dict):
        return []
    error = payload.get("error")
    if not isinstance(error, dict):
        return []
    req_id = (
        error.get("request_id")
        or error.get("requestId")
        or payload.get("request_id")
        or payload.get("requestId")
    )
    fields = _format_fields([
        ("Error Code", _diagnostic_tag(error.get("code"), ERROR_CODE_RE)),
        ("Status", _diagnostic_tag(error.get("status"), ERROR_CODE_RE)),
        ("Request ID", _diagnostic_tag(req_id, REQUEST_ID_RE)),
    ])
    raw_msg = error.get("message")
    msg = _split_error_text(raw_msg)[0] if isinstance(raw_msg, str) else ""
    if msg:
        fields.append(msg)
    return fields


def redact_error_text(value: object) -> str:
    """Redact credentials, tokens, URLs with query/auth, emails, and raw request/response dumps."""
    if not isinstance(value, str):
        return ""
    summary, dump = _split_error_text(value)
    if dump:
        parts = [p for p in (summary, *_envelope_details(dump), REDACTED_RAW) if p]
        sanitized = "\n".join(parts)
    else:
        sanitized = summary
    if len(sanitized) <= MAX_TEXT_CHARS and (dump or len(value) <= MAX_INPUT_CHARS):
        return sanitized
    cutoff = MAX_TEXT_CHARS - len(TRUNCATED) - 1
    return sanitized[:cutoff].rstrip() + "\n" + TRUNCATED


def _parse_iso_dt(value: str) -> datetime:
    s = value.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    s = FRAC_RE.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), s, count=1)
    return datetime.fromisoformat(s)


def _format_iso_utc(value: object) -> str:
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    if not isinstance(value, str) or not ISO_TIME_RE.match(value):
        return ""
    try:
        dt = _parse_iso_dt(value)
        return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except ValueError:
        return ""


def _ms_to_iso_utc(ms: int) -> str:
    try:
        dt = datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError("CLI step timestamp out of representable range.") from exc
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _parse_iso_ms(value: object) -> int | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = _parse_iso_dt(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000)


def _report_label(value: object) -> str:
    redacted = redact_error_text(value)
    return redacted.split("\n", 1)[0][:160]


def conversation_group_id(record: dict[str, object]) -> str:
    return str(
        record.get("root_conversation_id")
        or record.get("parent_conversation_id")
        or record.get("conversation_id")
        or ""
    )


def _is_useful_error_text(message: str) -> bool:
    return bool(message and message not in (REDACTED_RAW, REDACTED))


def has_error_details(record: dict[str, object]) -> bool:
    code = record.get("error_code")
    if (isinstance(code, int) and not isinstance(code, bool)) or (
        isinstance(code, str) and bool(ERROR_CODE_RE.match(code))
    ):
        return True
    return any(
        _is_useful_error_text(redact_error_text(record.get(k)))
        for k in ("user_error_message", "short_error", "full_error")
    )


def error_scopes(records: list[dict[str, object]]) -> list[dict[str, object]]:
    groups: dict[str, dict[str, object]] = {}
    for rec in records:
        gid = conversation_group_id(rec)
        if not gid:
            continue
        if gid not in groups:
            groups[gid] = {
                "id": gid,
                "count": 0,
                "latest": rec.get("occurred_at") or rec.get("observed_at") or "",
            }
        groups[gid]["count"] = int(groups[gid]["count"]) + 1
    return list(groups.values())


def _format_record(record: dict[str, object], group_id: str) -> str:
    conv_id = str(record.get("conversation_id") or "")
    traj_id = str(record.get("trajectory_id") or "")
    code = _diagnostic_tag(record.get("error_code"), ERROR_CODE_RE)
    seen_msgs: list[str] = []
    for key in ("user_error_message", "short_error", "full_error"):
        cleaned = redact_error_text(record.get(key))
        if _is_useful_error_text(cleaned) and cleaned not in seen_msgs:
            seen_msgs.append(cleaned)
    if not code and not seen_msgs:
        return ""

    occurred = _format_iso_utc(record.get("occurred_at"))
    time_label = "Conversation Updated At" if record.get("time_source") == "summary" else "Occurred At"
    time_value = occurred or _format_iso_utc(record.get("observed_at"))
    final_label = time_label if occurred else "First Observed At"

    step_idx = record.get("step_index")
    step_str = str(step_idx) if isinstance(step_idx, int) and not isinstance(step_idx, bool) and step_idx >= 0 else ""
    fields = _format_fields([
        (final_label, time_value),
        ("Model", _report_label(record.get("model"))),
        ("Child Conversation ID", conv_id if conv_id and conv_id != group_id else ""),
        ("Trajectory ID", traj_id if traj_id and traj_id != conv_id else ""),
        ("Step Index", step_str),
        ("Error Code", code),
    ])
    if seen_msgs:
        fields.extend(["", "Error Details:", "\n\n".join(seen_msgs)])
    return "\n".join(fields).lstrip()


def format_error_report(
    records: list[dict[str, object]],
    *,
    exported_at: datetime | None = None,
    app_version: str = "",
    platform_name: str = sys.platform,
) -> str:
    if not records:
        return ""
    grouped: dict[str, list[str]] = {}
    for rec in records:
        gid = conversation_group_id(rec)
        entry = _format_record(rec, gid)
        if not gid or not entry:
            continue
        grouped.setdefault(gid, []).append(entry)
    if not grouped:
        return ""

    header_fields = _format_fields([
        ("Exported At", _format_iso_utc(exported_at)),
        ("App Version", _report_label(app_version)),
        ("Platform", _report_label(platform_name)),
    ])
    header = "\n".join(["Antigravity CLI Error Report", *header_fields])
    sections = [
        "\n\n".join([f"Conversation ID: {gid}", *entries])
        for gid, entries in grouped.items()
    ]
    return "\n\n".join([header, *sections]) + "\n"


# ---------------------------------------------------------------------------
# Read-only SQLite reader
# ---------------------------------------------------------------------------

def _normalize_id(value: object) -> str | None:
    if isinstance(value, str) and CONVERSATION_ID_RE.match(value):
        return value.lower()
    return None


def _list_conversation_dbs(conv_dir: Path) -> dict[str, Path]:
    result: dict[str, Path] = {}
    if not conv_dir.is_dir() or conv_dir.is_symlink():
        return result
    with os.scandir(conv_dir) as entries:
        for entry in entries:
            if not entry.name.endswith(".db"):
                continue
            try:
                if not entry.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            cid = _normalize_id(entry.name[:-3])
            if cid:
                result[cid] = Path(entry.path)
    return result


def _open_readonly_sqlite(db_path: Path) -> sqlite3.Connection | None:
    try:
        st = db_path.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    uri = db_path.resolve(strict=False).as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=1.0)
    try:
        conn.execute("PRAGMA busy_timeout = 1000")
    except Exception:
        conn.close()
        raise
    return conn


def _read_summaries(
    profile_dir: Path,
) -> tuple[dict[str, tuple[str | None, int | None]], list[str]]:
    summaries_db = profile_dir / "conversation_summaries.db"
    if summaries_db.is_symlink():
        return {}, [f"Refusing symlinked summaries database: {summaries_db.name}"]
    if not summaries_db.exists():
        return {}, []
    conn: sqlite3.Connection | None = None
    try:
        conn = _open_readonly_sqlite(summaries_db)
        if conn is None:
            return {}, []
        rows = conn.execute(
            "SELECT conversation_id, parent_conversation_id, last_modified_time "
            "FROM conversation_summaries"
        ).fetchall()
        out: dict[str, tuple[str | None, int | None]] = {}
        for cid_raw, parent_raw, ts_raw in rows:
            cid = _normalize_id(cid_raw)
            if cid:
                out[cid] = (_normalize_id(parent_raw), _parse_iso_ms(ts_raw))
        return out, []
    except (sqlite3.Error, ValueError, OSError) as exc:
        return {}, [f"Could not read summaries database ({summaries_db.name}): {exc}"]
    finally:
        if conn is not None:
            conn.close()


def _indexed_root(cid: str, summaries: dict[str, tuple[str | None, int | None]]) -> tuple[str, bool]:
    visited: set[str] = set()
    cur = cid
    while cur in summaries:
        parent, _ = summaries[cur]
        if not parent:
            return cur, True
        if cur in visited:
            return cur, False
        visited.add(cur)
        cur = parent
    return cur, False


def _native_relations(
    conn: sqlite3.Connection,
    cid: str,
    summaries: dict[str, tuple[str | None, int | None]],
) -> dict[str, str | None]:
    row = conn.execute(
        "SELECT data FROM trajectory_metadata_blob WHERE id = 'main'"
    ).fetchone()
    parent_raw, root_raw = decode_trajectory_parents(row[0] if row else None)
    parent_id = _normalize_id(parent_raw) or (summaries[cid][0] if cid in summaries else None)
    root_id = _normalize_id(root_raw)
    if not root_id:
        root_id, _ = _indexed_root(parent_id or cid, summaries)
    return {
        "parent_conversation_id": parent_id,
        "root_conversation_id": root_id,
    }


def _changed_recently(db_path: Path, cutoff_ms: int) -> bool:
    for candidate in (db_path, Path(f"{db_path}-wal")):
        try:
            st = candidate.lstat()
            if int(st.st_mtime * 1000) > cutoff_ms:
                return True
        except OSError:
            continue
    return False


def _keep_newest(records: list[dict[str, object]], max_records: int) -> list[dict[str, object]]:
    records.sort(key=lambda r: str(r.get("occurred_at") or ""), reverse=True)
    if len(records) > max_records:
        del records[max_records:]
    return records


def read_cli_errors(
    profile_dir: Path,
    *,
    scope: str | None = None,
    days: int = DEFAULT_RETENTION_DAYS,
    max_records: int = DEFAULT_MAX_RECORDS,
    now_ms: int | None = None,
) -> tuple[list[dict[str, object]], list[str]]:
    """Read and redact recent error steps from `profile_dir/conversations/*.db`."""
    conv_files = _list_conversation_dbs(profile_dir / "conversations")
    if not conv_files:
        return [], []

    summaries, summary_warnings = _read_summaries(profile_dir)
    current_ms = int(datetime.now(tz=timezone.utc).timestamp() * 1000) if now_ms is None else now_ms
    cutoff_ms = current_ms - max(1, days) * 86_400_000
    records: list[dict[str, object]] = []
    warnings: dict[Path, str] = {}
    if summary_warnings:
        warnings[profile_dir / "conversation_summaries.db"] = summary_warnings[0]

    def with_db(db_path: Path, cid: str, fn, *, recent_only: bool = False):
        if db_path in warnings:
            return None
        if recent_only:
            summary_time = summaries.get(cid, (None, None))[1]
            if summary_time is not None and summary_time <= cutoff_ms and not _changed_recently(db_path, cutoff_ms):
                return None
        conn: sqlite3.Connection | None = None
        try:
            conn = _open_readonly_sqlite(db_path)
            if conn is None:
                return None
            return fn(conn)
        except (sqlite3.Error, ValueError, OSError) as exc:
            warnings[db_path] = f"Could not read CLI conversation ({db_path.name}): {exc}"
            return None
        finally:
            if conn is not None:
                conn.close()

    selected_group: str | None = None
    if scope:
        norm_scope = scope.lower()
        root_id, complete = _indexed_root(norm_scope, summaries)
        if not complete and norm_scope in conv_files:
            rel = with_db(conv_files[norm_scope], norm_scope, lambda c: _native_relations(c, norm_scope, summaries))
            selected_group = (rel or {}).get("root_conversation_id") or root_id
        else:
            selected_group = root_id

    for cid, db_path in sorted(conv_files.items()):
        idx_root, complete = _indexed_root(cid, summaries)
        if selected_group and complete and idx_root != selected_group:
            continue

        def collect(conn: sqlite3.Connection) -> None:
            identity: dict[str, str | None] | None = None
            traj_fallback: str | None = None
            traj_loaded = False
            rows = conn.execute(
                "SELECT idx, metadata, error_details, "
                "CASE WHEN length(error_details) > 0 THEN NULL ELSE step_payload END AS step_payload "
                "FROM steps WHERE step_type = 17 OR length(error_details) > 0"
            )
            for idx, meta_blob, err_blob, payload_blob in rows:
                meta = decode_step_metadata(meta_blob)
                summary_time = summaries.get(cid, (None, None))[1]
                occurred_ms = meta["time_ms"] if meta["time_ms"] is not None else summary_time
                if occurred_ms is None:
                    raise ValueError("CLI error step is missing a valid timestamp.")
                if occurred_ms <= cutoff_ms:
                    continue
                details = decode_error_details(err_blob, payload_blob)
                if not details:
                    continue
                redacted_details = {
                    "error_id": details["error_id"],
                    "error_code": details["error_code"],
                    "user_error_message": redact_error_text(details["user_error_message"]),
                    "short_error": redact_error_text(details["short_error"]),
                    "full_error": redact_error_text(details["full_error"]),
                }
                if not has_error_details(redacted_details):
                    continue
                if identity is None:
                    identity = _native_relations(conn, cid, summaries)
                if selected_group and identity["root_conversation_id"] != selected_group:
                    return
                traj_id = _normalize_id(meta["trajectory_id"])
                if not traj_id:
                    if not traj_loaded:
                        trow = conn.execute(
                            "SELECT trajectory_id FROM trajectory_meta WHERE cascade_id = ?",
                            (cid,),
                        ).fetchone()
                        traj_fallback = _normalize_id(trow[0]) if trow else None
                        traj_loaded = True
                    traj_id = traj_fallback
                rec: dict[str, object] = {
                    **redacted_details,
                    **identity,
                    "conversation_id": cid,
                    "trajectory_id": traj_id,
                    "step_index": idx,
                    "occurred_at": _ms_to_iso_utc(int(occurred_ms)),
                    "model": _report_label(meta["model"]),
                }
                if meta["time_ms"] is None:
                    rec["time_source"] = "summary"
                records.append(rec)
                if len(records) >= max_records * 2:
                    _keep_newest(records, max_records)

        with_db(db_path, cid, collect, recent_only=True)

    _keep_newest(records, max_records)
    return records, list(warnings.values())


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------

def default_profile_dir() -> Path:
    override = os.environ.get("AGY_CLI_PROFILE_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".gemini" / "antigravity-cli"


def _write_exclusive(path: Path, content: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            fp.write(content)
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Export redacted CLI conversation errors from ~/.gemini/antigravity-cli (read-only).",
    )
    parser.add_argument(
        "conversation_id",
        nargs="?",
        help="Optional conversation UUID to filter (default: most recently errored conversation group).",
    )
    parser.add_argument("--all", action="store_true", help="Export errors across all retained conversations.")
    parser.add_argument("--list", action="store_true", help="List conversations with recent errors and counts.")
    parser.add_argument("--output", type=Path, help="Output file path (must not already exist).")
    parser.add_argument("--stdout", action="store_true", help="Print the report to stdout instead of writing a file.")
    parser.add_argument("--profile", type=Path, help="Override agy profile directory (default: ~/.gemini/antigravity-cli).")
    parser.add_argument("--days", type=int, default=DEFAULT_RETENTION_DAYS, help="Retention window in days (default: 7).")
    parser.add_argument("--max-records", type=int, default=DEFAULT_MAX_RECORDS, help="Max records to keep (default: 500).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    scope_count = int(bool(args.conversation_id)) + int(args.all) + int(args.list)
    if scope_count > 1:
        parser.error("Specify at most one of CONVERSATION_ID, --all, or --list.")
    if args.list and (args.output is not None or args.stdout):
        parser.error("--list cannot be combined with --output or --stdout.")
    if args.output is not None and args.stdout:
        parser.error("--output cannot be combined with --stdout.")
    if args.conversation_id is not None and not _normalize_id(args.conversation_id):
        parser.error("CONVERSATION_ID must be a valid UUID.")
    if args.days < 1 or args.max_records < 1:
        parser.error("--days and --max-records must be positive integers.")

    profile_dir = (args.profile.expanduser() if args.profile else default_profile_dir())
    records, warnings = read_cli_errors(
        profile_dir,
        scope=args.conversation_id,
        days=args.days,
        max_records=args.max_records,
    )
    if warnings:
        warning_text = "Some CLI conversations could not be read completely:\n" + "\n".join(warnings)
        if not records:
            print(warning_text, file=sys.stderr)
            return 1
        print(warning_text, file=sys.stderr)

    if not records:
        if args.conversation_id:
            print(
                f"No exportable errors found for conversation {args.conversation_id} "
                f"in the last {args.days} days. Run --list to inspect available conversations.",
                file=sys.stderr,
            )
            return 1
        print(f"No exportable CLI conversation errors in the last {args.days} days.")
        return 0

    if args.list:
        print("Conversation ID\tErrors\tLatest Error (UTC)")
        for grp in error_scopes(records):
            print(f"{grp['id']}\t{grp['count']}\t{grp['latest']}")
        return 0

    latest_gid = conversation_group_id(records[0])
    selected = records if (args.conversation_id or args.all) else [
        r for r in records if conversation_group_id(r) == latest_gid
    ]
    now = datetime.now(tz=timezone.utc)
    report = format_error_report(selected, exported_at=now, platform_name=sys.platform)
    if not report:
        print("Selected conversation has no exportable error details.", file=sys.stderr)
        return 1

    if warnings:
        report += f"\nNote: {len(warnings)} conversation database(s) could not be read completely.\n"

    if args.stdout:
        sys.stdout.write(report)
        return 0

    stamp = now.strftime("%Y-%m-%dT%H-%M-%SZ")
    out_path = args.output if args.output is not None else Path.cwd() / f"agy-cli-errors-{stamp}.txt"
    try:
        _write_exclusive(out_path, report)
    except FileExistsError:
        print(f"Output file already exists: {out_path}. Specify a new path with --output.", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Failed to write {out_path}: {exc}", file=sys.stderr)
        return 1

    print(f"Exported {len(selected)} error(s) to {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
