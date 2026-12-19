from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
from typing import Any

SIGNATURE_VERSION = 1
SIGNATURE_ALGORITHM = "hmac-sha256"
SIGNING_KEY_ENV = "DIODEGUARD_SIGNING_KEY"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_key() -> str:
    """Return a new random 256-bit key as hex text."""
    return secrets.token_hex(32)


def key_bytes(key: str | bytes | None) -> bytes:
    if key is None:
        key = os.environ.get(SIGNING_KEY_ENV)
    if key is None:
        raise ValueError(
            f"signing key is required (pass a key or set {SIGNING_KEY_ENV})"
        )
    raw = key if isinstance(key, bytes) else str(key).encode("utf-8")
    if not raw:
        raise ValueError("signing key must not be empty")
    return raw


def load_key_file(path: str | Path) -> str:
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text:
        raise ValueError("signing key file is empty")
    return text


def key_fingerprint(key: str | bytes | None) -> str:
    return hashlib.sha256(key_bytes(key)).hexdigest()[:16]


def compute_hmac(data: bytes, key: str | bytes | None) -> str:
    return hmac.new(key_bytes(key), data, hashlib.sha256).hexdigest()


def verify_hmac(data: bytes, key: str | bytes | None, signature: str) -> bool:
    expected = compute_hmac(data, key)
    return hmac.compare_digest(expected, str(signature).strip().lower())


def file_sha256(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _manifest_bytes(manifest: dict[str, Any]) -> bytes:
    signed = {
        key: manifest.get(key)
        for key in (
            "version",
            "artifact",
            "size",
            "sha256",
            "algorithm",
            "signed_at",
            "key_id",
        )
    }
    return json.dumps(signed, sort_keys=True, separators=(",", ":")).encode("utf-8")


def default_signature_path(path: str | Path) -> Path:
    target = Path(path)
    return target.with_name(target.name + ".sig.json")


def sign_file(
    path: str | Path,
    key: str | bytes | None = None,
    *,
    signature_path: str | Path | None = None,
    key_id: str | None = None,
) -> Path:
    """Write a detached HMAC-SHA256 signature manifest for an artifact file."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"artifact not found: {target}")
    resolved_key = key_bytes(key)
    manifest: dict[str, Any] = {
        "version": SIGNATURE_VERSION,
        "artifact": target.name,
        "size": target.stat().st_size,
        "sha256": file_sha256(target),
        "algorithm": SIGNATURE_ALGORITHM,
        "signed_at": _utc_now(),
        "key_id": key_id if key_id is not None else key_fingerprint(resolved_key),
    }
    manifest["signature"] = compute_hmac(_manifest_bytes(manifest), resolved_key)
    output = Path(signature_path) if signature_path else default_signature_path(target)
    output.parent.mkdir(parents=True, exist_ok=True)
    temp = output.with_name(output.name + ".tmp")
    temp.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temp, output)
    return output


def inspect_file_signature(
    path: str | Path,
    key: str | bytes | None = None,
    *,
    signature_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify an artifact manifest and return an explainable result dict."""
    target = Path(path)
    sig_path = Path(signature_path) if signature_path else default_signature_path(target)
    result: dict[str, Any] = {
        "verified": False,
        "reason": None,
        "artifact": str(target),
        "signature_path": str(sig_path),
        "expected_sha256": None,
        "actual_sha256": None,
        "expected_size": None,
        "actual_size": None,
        "algorithm": None,
        "key_id": None,
    }
    if not sig_path.is_file():
        result["reason"] = "signature file not found"
        return result
    if not target.is_file():
        result["reason"] = "artifact file not found"
        return result
    try:
        manifest = json.loads(sig_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        result["reason"] = f"invalid signature manifest: {exc}"
        return result
    if not isinstance(manifest, dict):
        result["reason"] = "signature manifest must be a JSON object"
        return result
    result["expected_sha256"] = manifest.get("sha256")
    result["expected_size"] = manifest.get("size")
    result["algorithm"] = manifest.get("algorithm")
    result["key_id"] = manifest.get("key_id")
    if manifest.get("version") != SIGNATURE_VERSION:
        result["reason"] = f"unsupported signature manifest version: {manifest.get('version')!r}"
        return result
    if manifest.get("algorithm") != SIGNATURE_ALGORITHM:
        result["reason"] = f"unsupported signature algorithm: {manifest.get('algorithm')!r}"
        return result
    if manifest.get("artifact") != target.name:
        result["reason"] = "signature manifest artifact name mismatch"
        return result
    actual_sha = file_sha256(target)
    actual_size = target.stat().st_size
    result["actual_sha256"] = actual_sha
    result["actual_size"] = actual_size
    if manifest.get("sha256") != actual_sha:
        result["reason"] = "artifact digest mismatch"
        return result
    if int(manifest.get("size", -1)) != actual_size:
        result["reason"] = "artifact size mismatch"
        return result
    signature = str(manifest.get("signature", ""))
    if not verify_hmac(_manifest_bytes(manifest), key, signature):
        result["reason"] = "HMAC signature mismatch"
        return result
    result["verified"] = True
    result["reason"] = "ok"
    return result


def verify_file(
    path: str | Path,
    key: str | bytes | None = None,
    *,
    signature_path: str | Path | None = None,
) -> bool:
    return bool(
        inspect_file_signature(path, key, signature_path=signature_path)["verified"]
    )
