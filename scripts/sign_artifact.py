from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.signing import (
    SIGNING_KEY_ENV,
    generate_key,
    inspect_file_signature,
    load_key_file,
    sign_file,
)


def _resolve_key(args: argparse.Namespace) -> str | None:
    if args.key:
        return args.key
    if args.key_file:
        return load_key_file(args.key_file)
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description="Sign or verify DiodeGuard artifacts with HMAC-SHA256")
    parser.add_argument("command", choices=("keygen", "sign", "verify"))
    parser.add_argument("--path", default=None, help="artifact file for sign/verify")
    parser.add_argument("--signature", default=None, help="optional detached signature path")
    parser.add_argument("--key", default=None, help=f"signing key (or set {SIGNING_KEY_ENV})")
    parser.add_argument("--key-file", default=None, help="file containing the signing key")
    parser.add_argument("--key-id", default=None)
    parser.add_argument("--output", default=None, help="output path for keygen")
    args = parser.parse_args()

    if args.command == "keygen":
        key = generate_key()
        if args.output:
            output = Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(key + "\n", encoding="utf-8")
            print(json.dumps({"key_file": str(output), "note": "keep the key private"}, sort_keys=True))
        else:
            print(json.dumps({"key": key, "note": "keep the key private"}, sort_keys=True))
        return
    if not args.path:
        parser.error("--path is required for sign/verify")
    key = _resolve_key(args)
    if args.command == "sign":
        signature_path = sign_file(
            args.path,
            key,
            signature_path=args.signature,
            key_id=args.key_id,
        )
        print(json.dumps({"signed": args.path, "signature_path": str(signature_path)}, sort_keys=True))
        return
    result = inspect_file_signature(args.path, key, signature_path=args.signature)
    print(json.dumps(result, indent=2, sort_keys=True))
    if not result["verified"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
