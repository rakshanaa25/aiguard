"""Bounded text I/O for operator-authorized repository files."""
import hashlib
import os
from pathlib import Path, PureWindowsPath
import re
import stat
from tempfile import NamedTemporaryFile

from .redact import redact_text

MAX_BYTES = 16_000
SEGMENT = re.compile(r"[A-Za-z0-9_. -]+")


def checked_file(root, relative):
    parts = relative.split("/")
    if any(not SEGMENT.fullmatch(p) or p in (".", "..") or p.endswith((".", " ")) or
           p.casefold() == ".git" or PureWindowsPath(p).is_reserved() for p in parts):
        raise ValueError("Expected a safe, repository-relative file path.")
    path = root
    for part in parts:
        path = path / part
        meta = path.lstat()
        if stat.S_ISLNK(meta.st_mode) or getattr(meta, "st_file_attributes", 0) & 0x400:
            raise ValueError("Linked paths are outside the repository tool boundary.")
    if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
        raise ValueError("Expected an existing regular file without hard links.")
    return path, meta


def snapshot(root, relative):
    path, meta = checked_file(root, relative)
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(meta, opened) or opened.st_nlink != 1:
            raise ValueError("The file changed while it was opening.")
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES or b"\x00" in data:
        raise ValueError("The repository tools require small UTF-8 text files.")
    content = data.decode("utf-8")
    if redact_text(content, entropy=False)[1]:
        raise ValueError("The file contains a recognized secret and cannot be opened by this tool.")
    return path, meta, content, hashlib.sha256(data).hexdigest()


def read_file(root, relative):
    _, _, content, digest = snapshot(root, relative)
    return {"ok": True, "content": content, "sha256": digest}


def write_file(root, relative, content, expected):
    path, meta, _, digest = snapshot(root, relative)
    data = content.encode("utf-8")
    if digest != expected:
        raise ValueError("The file changed. Read it again before proposing an edit.")
    if len(data) > MAX_BYTES or b"\x00" in data or redact_text(content, entropy=False)[1]:
        raise ValueError("The replacement must be small UTF-8 text without recognized secrets.")
    temporary = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".shadowrun-", delete=False) as stream:
            temporary = stream.name
            stream.write(data)
        os.chmod(temporary, stat.S_IMODE(meta.st_mode))
        _, current, _, current_digest = snapshot(root, relative)
        if not os.path.samestat(meta, current) or current_digest != expected:
            raise ValueError("The file changed before the edit could be saved.")
        os.replace(temporary, path)
        return {"ok": True, "sha256": hashlib.sha256(data).hexdigest()}
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)
