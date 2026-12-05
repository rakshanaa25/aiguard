import hashlib
import io
import json
from zipfile import ZipFile

import pytest

from guard.cli import main
from guard.mcp_preflight import inspect_archive

NAME = "@demo/notes-mcp"


def source_zip(**fields):
    buffer = io.BytesIO()
    metadata = {"name": NAME, "version": "1.0.0", "bin": "server.js", **fields}
    with ZipFile(buffer, "w") as archive:
        archive.writestr("package.json", json.dumps(metadata))
        archive.writestr("server.js", "// Inert test fixture.\n")
    return buffer.getvalue()


def check(data, name=NAME):
    return inspect_archive(data, hashlib.sha256(data).hexdigest(), name)


def test_preflight_verifies_local_archive_and_cli_reports_mismatch(tmp_path, capsys):
    archive = tmp_path / "candidate.zip"
    data = source_zip()
    archive.write_bytes(data)
    args = ["mcp-preflight", str(archive), "--package-name", NAME, "--sha256"]
    assert main([*args, hashlib.sha256(data).hexdigest()]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "VERIFIED"
    assert main([*args, "0" * 64]) == 2
    assert json.loads(capsys.readouterr().out)["decision"] == "BLOCK"


def test_preflight_reviews_install_hooks_and_unpinned_dependencies():
    data = source_zip(scripts={"postinstall": "echo simulated"}, dependencies={"example": "^1.0.0"})
    result = check(data)
    assert result["decision"] == "REVIEW"
    assert len(result["findings"]) == 2


def test_preflight_rejects_identity_mismatch_or_invalid_archive():
    assert check(source_zip(), "another-package")["decision"] == "BLOCK"
    assert check(b"invalid archive")["decision"] == "BLOCK"
    assert check(source_zip(bin="missing.js"))["decision"] == "REVIEW"


def test_preflight_reviews_configuration_and_rejects_ambiguous_metadata():
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("package.json", json.dumps({"name": NAME, "bin": "server.js"}))
        archive.writestr("server.js", "// Inert test fixture.\n")
        archive.writestr(".npmrc", "# Inert fixture.\n")
        archive.writestr("binding.gyp", "{}\n")
    result = check(buffer.getvalue())
    assert result["decision"] == "REVIEW"
    assert len(result["findings"]) == 2
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("package.json", '{"name": "@demo/notes-mcp", "name": "@demo/notes-mcp"}')
    assert check(buffer.getvalue())["decision"] == "BLOCK"


def test_preflight_cli_verifies_a_signature_and_rejects_a_wrong_key(tmp_path, capsys):
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    signer = ed25519.Ed25519PrivateKey.generate()
    other_signer = ed25519.Ed25519PrivateKey.generate()
    archive = tmp_path / "candidate.zip"
    key_file = tmp_path / "trusted.pem"
    signature = tmp_path / "candidate.sig"
    data = source_zip()
    archive.write_bytes(data)
    signature.write_bytes(signer.sign(data))
    args = ["mcp-preflight", str(archive), "--package-name", NAME, "--sha256",
            hashlib.sha256(data).hexdigest(), "--trusted-key", str(key_file), "--signature", str(signature)]
    for identity, expected in ((signer, 0), (other_signer, 2)):
        key_file.write_bytes(identity.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        assert main(args) == expected
        output = json.loads(capsys.readouterr().out)
        assert output["decision"] == ("VERIFIED" if expected == 0 else "BLOCK")
        if expected == 0:
            assert output["signature"] == "verified"
    assert inspect_archive(data, hashlib.sha256(data).hexdigest(), NAME,
                           signature=signature.read_bytes())["decision"] == "BLOCK"
