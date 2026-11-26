import hashlib

from ..contract import ToolError
from ..paths import PathDenied, is_reserved_rel, rel_to_workspace, resolve_in_workspace

TOOL_NAME = "fs.read"
VERSION = "0.1.1"
DEFAULT_MAX_BYTES = 200000
SNIFF_BYTES = 8192


def run(input_data):
    if not isinstance(input_data, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    path = input_data.get("path")
    if not isinstance(path, str) or not path:
        raise ToolError("INVALID_INPUT", "path is required")
    max_bytes = input_data.get("max_bytes", DEFAULT_MAX_BYTES)
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise ToolError("INVALID_INPUT", "max_bytes must be a positive integer")
    try:
        resolved = resolve_in_workspace(path)
    except PathDenied as e:
        raise ToolError("PATH_DENIED", str(e))
    rel = rel_to_workspace(resolved)
    if is_reserved_rel(rel):
        raise ToolError("RESERVED_PATH", f"cannot read from reserved namespace: {rel}")
    if not resolved.exists():
        raise ToolError("NOT_FOUND", f"no such file: {path}")
    if resolved.is_dir():
        raise ToolError("IS_DIRECTORY", f"is a directory: {path}")
    if not resolved.is_file():
        raise ToolError("NOT_FOUND", f"not a regular file: {path}")
    try:
        with open(resolved, "rb") as f:
            head = f.read(SNIFF_BYTES)
            if b"\x00" in head:
                raise ToolError("BINARY_FILE", "file appears to be binary")
            f.seek(0)
            # Read up to max_bytes + 4 so we can verify UTF-8 validity across a multibyte boundary
            raw_probe = f.read(max_bytes + 4)
    except ToolError:
        raise
    except OSError as e:
        raise ToolError("IO_ERROR", str(e))
    truncated = len(raw_probe) > max_bytes
    raw = raw_probe[:max_bytes]
    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        # If truncation split a valid multibyte UTF-8 sequence at the very end, trim the incomplete tail bytes
        if truncated and e.end == len(raw) and (len(raw) - e.start) <= 3:
            try:
                raw_probe[: e.start + 4].decode("utf-8")
            except UnicodeDecodeError as e2:
                if e2.start <= e.start:
                    raise ToolError("INVALID_UTF8", "file is not valid UTF-8")
            raw = raw[: e.start]
            try:
                content = raw.decode("utf-8")
            except UnicodeDecodeError:
                raise ToolError("INVALID_UTF8", "file is not valid UTF-8")
        else:
            raise ToolError("INVALID_UTF8", "file is not valid UTF-8")
    return {
        "path": rel,
        "content": content,
        "bytes_read": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "truncated": truncated,
    }, truncated
