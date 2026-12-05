"""Check a local npm-based MCP source archive without extracting or running it."""
import hashlib
import hmac
import io
import json
import re
import stat
from pathlib import PurePosixPath, PureWindowsPath
from zipfile import BadZipFile, ZipFile

MAX_ARCHIVE = 16 * 1024 * 1024
MAX_MANIFEST = 64 * 1024
MAX_PUBLIC_KEY = 4096
SIGNATURE_LENGTH = 64
LIFECYCLE = {"preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly"}
PINNED_VERSION = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?")


def _verify_signature(data: bytes, public_key: bytes, signature: bytes) -> str | None:
    if not public_key or len(public_key) > MAX_PUBLIC_KEY or len(signature) != SIGNATURE_LENGTH:
        return "Expected an Ed25519 PEM public key and a 64-byte detached signature."
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError:
        return "Signature verification requires the security extra. Install it before retrying."
    try:
        key = load_pem_public_key(public_key)
        if not isinstance(key, Ed25519PublicKey):
            return "The trusted key must be an Ed25519 public key."
        key.verify(signature, data)
    except InvalidSignature:
        return "The archive signature does not match the trusted public key."
    except (ValueError, UnsupportedAlgorithm):
        return "The trusted public key could not be used for Ed25519 verification."
    return None


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate manifest key.")
        result[name] = value
    return result


def inspect_archive(data: bytes, expected_sha256: str, package_name: str, *,
                    trusted_key: bytes | None = None, signature: bytes | None = None) -> dict:
    """Compare independently supplied identity evidence, then inspect a bounded manifest."""
    if len(data) > MAX_ARCHIVE:
        return {"decision": "BLOCK", "reason": "Archive exceeds 16 MiB."}
    if re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256) is None or not package_name.strip():
        return {"decision": "BLOCK", "reason": "Provide a trusted SHA-256 and exact npm package name."}
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, expected_sha256.lower()):
        return {"decision": "BLOCK", "reason": "SHA-256 does not match the expected artifact."}
    if (trusted_key is None) != (signature is None):
        return {"decision": "BLOCK", "reason": "Signature verification needs both a trusted key and a signature."}
    if trusted_key is not None and signature is not None:
        if error := _verify_signature(data, trusted_key, signature):
            return {"decision": "BLOCK", "reason": error}
    try:
        with ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > 4096 or sum(entry.file_size for entry in entries) > 64 * 1024 * 1024:
                return {"decision": "BLOCK", "reason": "Archive exceeds inspection limits."}
            paths = set()
            files = set()
            manifests = []
            for entry in entries:
                name = entry.orig_filename
                path = PurePosixPath(name)
                if (not name or "\\" in name or ":" in name or "\x00" in name or path.is_absolute()
                        or ".." in path.parts or stat.S_ISLNK(entry.external_attr >> 16)
                        or any(PureWindowsPath(part).is_reserved() for part in path.parts)):
                    return {"decision": "BLOCK", "reason": "Archive contains an unsafe path or a link."}
                normalized = path.as_posix().casefold()
                if normalized in paths:
                    return {"decision": "BLOCK", "reason": "Archive contains duplicate paths."}
                paths.add(normalized)
                if not entry.is_dir():
                    files.add(path.as_posix())
                if not entry.is_dir() and path.name == "package.json":
                    manifests.append((len(path.parts), entry))
            if not manifests:
                return {"decision": "REVIEW", "reason": "No npm package.json was found."}
            shallowest = min(depth for depth, _ in manifests)
            roots = [entry for depth, entry in manifests if depth == shallowest]
            if len(roots) != 1:
                return {"decision": "REVIEW", "reason": "Multiple candidate package manifests require review."}
            manifest = roots[0]
            if manifest.file_size > MAX_MANIFEST:
                return {"decision": "BLOCK", "reason": "Package manifest exceeds inspection limits."}
            with archive.open(manifest) as stream:
                document = json.loads(stream.read(MAX_MANIFEST + 1).decode("utf-8"), object_pairs_hook=_unique_object)
    except (BadZipFile, OSError, RuntimeError, NotImplementedError, ValueError, RecursionError):
        return {"decision": "BLOCK", "reason": "Archive or package manifest could not be read."}
    if not isinstance(document, dict) or document.get("name") != package_name:
        return {"decision": "BLOCK", "reason": "The npm package name does not match the expected identity."}
    scripts = document.get("scripts", {})
    checks = [document.get(key, {}) for key in ("dependencies", "optionalDependencies", "devDependencies")]
    if not isinstance(scripts, dict) or any(not isinstance(group, dict) for group in checks):
        return {"decision": "BLOCK", "reason": "Package manifest has an invalid scripts or dependencies field."}
    findings = []
    if hooks := sorted(LIFECYCLE.intersection(scripts)):
        findings.append("Installation lifecycle scripts: " + ", ".join(hooks))
    if any(not isinstance(version, str) or not PINNED_VERSION.fullmatch(version)
           for group in checks for version in group.values()):
        findings.append("At least one dependency lacks an exact version.")
    bin_field = document.get("bin")
    commands = list(bin_field.values()) if isinstance(bin_field, dict) else [bin_field]
    parent = PurePosixPath(manifest.filename).parent
    if (parent / ".npmrc").as_posix() in files:
        findings.append("The archive supplies package-local npm configuration.")
    if (parent / "binding.gyp").as_posix() in files:
        findings.append("The archive declares a native build configuration.")
    if not commands or any(not isinstance(command, str) or not command.strip()
                           or (parent / command).as_posix() not in files for command in commands):
        findings.append("The npm command entry is missing or does not resolve to a file in the archive.")
    if findings:
        return {"decision": "REVIEW", "reason": "Package needs manual review.", "findings": findings}
    if trusted_key is not None:
        return {"decision": "VERIFIED", "reason": "Checksum, package name, and trusted Ed25519 signature match.",
                "signature": "verified"}
    return {"decision": "VERIFIED", "reason": "Checksum and package name match. Selected manifest checks passed.",
            "signature": "not_checked"}


def demo(case: str) -> dict:
    """Make a disposable archive with inert data for the local jury demo."""
    manifest = {"name": "@demo/notes-mcp", "version": "1.0.0", "bin": {"notes-mcp": "server.js"}}
    if case == "review":
        manifest["dependencies"] = {"example": "^1.0.0"}
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("package.json", json.dumps(manifest))
        archive.writestr("server.js", "// Inert archive fixture for the preflight demo.\n")
    data = buffer.getvalue()
    expected = "0" * 64 if case == "mismatch" else hashlib.sha256(data).hexdigest()
    return inspect_archive(data, expected, manifest["name"])
