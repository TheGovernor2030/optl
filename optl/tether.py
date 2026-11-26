import base64
import gzip
import hashlib
import json
import os
import time
import uuid
import zlib
from pathlib import Path

from .contract import ToolError
from .paths import (
    PathDenied,
    is_reserved_rel,
    is_safe_identifier,
    rel_to_workspace,
    resolve_in_workspace,
    strict_int,
    workspace_root,
)

MAX_SPILL_BYTES = 50_000_000
MAX_BUNDLE_UNCOMPRESSED_BYTES = 50_000_000
DEFAULT_HEAD = 15
DEFAULT_TAIL = 25
MAX_SLICE_LINES = 5000
INLINE_BUNDLE_CAP = 64 * 1024


def _tether_dir():
    d = workspace_root() / ".audit" / "tether"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _streams_dir():
    d = _tether_dir() / "streams"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _bundles_dir():
    d = _tether_dir() / "bundles"
    d.mkdir(parents=True, exist_ok=True)
    return d


def spill(d):
    if not isinstance(d, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    content = d.get("content")
    if not isinstance(content, str):
        raise ToolError("INVALID_INPUT", "content must be a string")
    raw_bytes = content.encode("utf-8")
    if len(raw_bytes) > MAX_SPILL_BYTES:
        raise ToolError("TOO_LARGE", f"content exceeds {MAX_SPILL_BYTES} bytes")
    name = d.get("stream_name", "stream")
    if not is_safe_identifier(name):
        raise ToolError("INVALID_INPUT", "stream_name must be a safe alphanumeric/underscore/hyphen identifier")
    try:
        max_head = strict_int(d.get("max_head", DEFAULT_HEAD), "max_head")
        max_tail = strict_int(d.get("max_tail", DEFAULT_TAIL), "max_tail")
    except ValueError as e:
        raise ToolError("INVALID_INPUT", str(e))
    if max_head < 0 or max_tail < 0:
        raise ToolError("INVALID_INPUT", "max_head/max_tail must be >= 0")
    stream_id = f"{name}_{uuid.uuid4().hex[:12]}"
    p = _streams_dir() / f"{stream_id}.log"
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, p)
    lines = content.splitlines()
    total_lines = len(lines)
    total_bytes = len(raw_bytes)
    if total_lines <= max_head + max_tail:
        snippet, omitted = lines, 0
    else:
        omitted = total_lines - max_head - max_tail
        head_part = lines[:max_head] if max_head > 0 else []
        tail_part = lines[-max_tail:] if max_tail > 0 else []
        marker = f"... [TETHER: OMITTED {omitted} LINES (~{round(total_bytes/1024, 1)} KB)] ..."
        snippet = head_part + [marker] + tail_part
    return {
        "stream_id": stream_id,
        "total_lines": total_lines,
        "total_bytes": total_bytes,
        "total_kb": round(total_bytes / 1024, 2),
        "omitted_lines": omitted,
        "context_safe_view": "\n".join(snippet),
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
    }, False


def slice_(d):
    if not isinstance(d, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    stream_id = d.get("stream_id")
    if not is_safe_identifier(stream_id):
        raise ToolError("INVALID_INPUT", "invalid stream_id")
    try:
        start_line = strict_int(d.get("start_line", 1), "start_line")
        end_line = strict_int(d.get("end_line", start_line + 100), "end_line")
    except ValueError as e:
        raise ToolError("INVALID_INPUT", str(e))
    if start_line < 1 or end_line < start_line:
        raise ToolError("INVALID_INPUT", "invalid line range")
    if end_line - start_line + 1 > MAX_SLICE_LINES:
        raise ToolError("TOO_LARGE", f"slice exceeds {MAX_SLICE_LINES} lines")
    p = _streams_dir() / f"{stream_id}.log"
    if not p.exists():
        raise ToolError("STREAM_NOT_FOUND", stream_id)
    lines = p.read_text(encoding="utf-8").splitlines()
    total = len(lines)
    start = min(start_line, total) - 1 if total > 0 else 0
    end = min(end_line, total)
    return {
        "stream_id": stream_id,
        "total_lines": total,
        "slice_range": f"{start+1}-{end}",
        "content": "\n".join(lines[start:end]),
    }, False


def pack(d):
    if not isinstance(d, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    paths = d.get("paths")
    if not isinstance(paths, list) or not paths:
        raise ToolError("INVALID_INPUT", "paths must be a non-empty list")
    inline = bool(d.get("inline", False))
    manifest = {}
    packed = []
    total_raw = 0
    for pstr in paths:
        if not isinstance(pstr, str):
            raise ToolError("INVALID_INPUT", "each path must be a string")
        try:
            resolved = resolve_in_workspace(pstr, forbid_symlinks=True)
        except PathDenied as e:
            raise ToolError("PATH_DENIED", str(e))
        rel = rel_to_workspace(resolved)
        if is_reserved_rel(rel):
            raise ToolError("RESERVED_PATH", f"cannot pack reserved namespace: {rel}")
        if not resolved.exists() or not resolved.is_file():
            raise ToolError("NOT_FOUND", f"not a file: {pstr}")
        raw = resolved.read_bytes()
        total_raw += len(raw)
        if total_raw > MAX_BUNDLE_UNCOMPRESSED_BYTES:
            raise ToolError("TOO_LARGE", f"bundle raw bytes exceed {MAX_BUNDLE_UNCOMPRESSED_BYTES}")
        manifest[rel] = {"size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        packed.append({"path": rel, "content_b64": base64.b64encode(raw).decode("ascii")})
    payload = json.dumps({"manifest": manifest, "files": packed}, sort_keys=True).encode("utf-8")
    compressed = gzip.compress(payload, compresslevel=9)
    if inline and len(compressed) > INLINE_BUNDLE_CAP:
        raise ToolError("TOO_LARGE", f"compressed bundle exceeds inline cap ({INLINE_BUNDLE_CAP} bytes); use bundle_id")
    bundle_id = f"bnd_{uuid.uuid4().hex[:16]}"
    bdir = _bundles_dir() / bundle_id
    bdir.mkdir(parents=True, exist_ok=True)
    (bdir / "bundle.json.gz").write_bytes(compressed)
    (bdir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    result = {
        "bundle_id": bundle_id,
        "files_count": len(packed),
        "uncompressed_bytes": len(payload),
        "wire_bytes": len(compressed),
        "sha256": hashlib.sha256(compressed).hexdigest(),
        "bundle_path": bdir.relative_to(workspace_root()).as_posix(),
    }
    if inline:
        result["payload_b64_gzip"] = base64.b64encode(compressed).decode("ascii")
    return result, False


def _bounded_gzip_decompress(compressed: bytes, max_bytes: int = MAX_BUNDLE_UNCOMPRESSED_BYTES) -> bytes:
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = decomp.decompress(compressed, max_bytes + 1)
    except Exception as e:
        raise ToolError("CORRUPT_BUNDLE", str(e))
    if len(out) > max_bytes or decomp.unconsumed_tail:
        raise ToolError("TOO_LARGE", f"decompressed bundle exceeds {max_bytes} bytes")
    return out


def unpack(d):
    if not isinstance(d, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    b64, bundle_id = d.get("b64_gzip"), d.get("bundle_id")
    target_rel = d.get("target_dir", ".")
    if not isinstance(target_rel, str) or not target_rel:
        raise ToolError("INVALID_INPUT", "target_dir must be a non-empty string")
    try:
        target = resolve_in_workspace(target_rel, forbid_symlinks=True)
    except PathDenied as e:
        raise ToolError("PATH_DENIED", str(e))
    if bundle_id:
        if not is_safe_identifier(bundle_id):
            raise ToolError("INVALID_INPUT", "invalid bundle_id")
        src = _bundles_dir() / bundle_id / "bundle.json.gz"
        if not src.exists():
            raise ToolError("BUNDLE_NOT_FOUND", bundle_id)
        compressed = src.read_bytes()
    elif b64:
        if not isinstance(b64, str):
            raise ToolError("INVALID_INPUT", "b64_gzip must be a string")
        try:
            compressed = base64.b64decode(b64, validate=True)
        except Exception as e:
            raise ToolError("INVALID_INPUT", f"bad base64: {e}")
    else:
        raise ToolError("INVALID_INPUT", "bundle_id or b64_gzip required")

    raw_json = _bounded_gzip_decompress(compressed, MAX_BUNDLE_UNCOMPRESSED_BYTES)
    try:
        data = json.loads(raw_json.decode("utf-8"))
    except Exception as e:
        raise ToolError("CORRUPT_BUNDLE", str(e))
    if not isinstance(data, dict) or not isinstance(data.get("files"), list):
        raise ToolError("CORRUPT_BUNDLE", "bundle missing files list")

    ws_root = workspace_root()
    restored = []
    total_written = 0
    for item in data.get("files", []):
        if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not isinstance(item.get("content_b64"), str):
            raise ToolError("CORRUPT_BUNDLE", "malformed file entry in bundle")
        rel = item["path"]
        if not rel or rel.startswith("/") or "\\" in rel or ".." in Path(rel).parts:
            raise ToolError("PATH_DENIED", f"unsafe path in bundle: {rel}")
        candidate_dest = target / rel
        # Reject symlink traversal on any intermediate directory or destination
        try:
            resolved_dest = resolve_in_workspace(str(candidate_dest), forbid_symlinks=True)
        except PathDenied as e:
            raise ToolError("PATH_DENIED", str(e))
        rel_dest = rel_to_workspace(resolved_dest)
        if is_reserved_rel(rel_dest):
            raise ToolError("RESERVED_PATH", f"cannot unpack into reserved namespace: {rel_dest}")
        try:
            raw = base64.b64decode(item["content_b64"], validate=True)
        except Exception as e:
            raise ToolError("CORRUPT_BUNDLE", f"invalid file base64: {e}")
        total_written += len(raw)
        if total_written > MAX_BUNDLE_UNCOMPRESSED_BYTES:
            raise ToolError("TOO_LARGE", f"restored bytes exceed {MAX_BUNDLE_UNCOMPRESSED_BYTES}")
        resolved_dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = resolved_dest.with_name(resolved_dest.name + ".tether-tmp")
        tmp.write_bytes(raw)
        os.replace(tmp, resolved_dest)
        restored.append(resolved_dest.relative_to(ws_root).as_posix())
    return {"restored_files": restored, "count": len(restored)}, False


def _read_int_file(p):
    try:
        v = Path(p).read_text().strip()
        return None if v == "max" else int(v)
    except Exception:
        return None


def vitals(d):
    mem_usage = _read_int_file("/sys/fs/cgroup/memory.current")
    mem_limit = _read_int_file("/sys/fs/cgroup/memory.max")
    if mem_usage is not None:
        mem_usage = round(mem_usage / (1024 * 1024), 2)
    if mem_limit is not None:
        mem_limit = round(mem_limit / (1024 * 1024), 2)
    elif Path("/sys/fs/cgroup/memory.max").exists():
        mem_limit = "unlimited"
    if mem_usage is None:
        try:
            status = Path("/proc/self/status").read_text().splitlines()
            for line in status:
                if line.startswith("VmRSS:"):
                    mem_usage = round(int(line.split()[1]) / 1024, 2)
                    break
        except Exception:
            pass
    if mem_usage is None:
        try:
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemAvailable:"):
                    mem_usage = round(int(line.split()[1]) / 1024, 2)
                    break
        except Exception:
            pass
    try:
        st = os.statvfs(str(workspace_root()))
        free_disk = round((st.f_bavail * st.f_frsize) / (1024 * 1024), 2)
        total_disk = round((st.f_blocks * st.f_frsize) / (1024 * 1024), 2)
    except Exception:
        free_disk = total_disk = None
    return {
        "memory_used_mb": mem_usage,
        "memory_limit_mb": mem_limit,
        "disk_free_mb": free_disk,
        "disk_total_mb": total_disk,
        "cpu_count": os.cpu_count(),
        "pid": os.getpid(),
        "timestamp": time.time(),
    }, False
