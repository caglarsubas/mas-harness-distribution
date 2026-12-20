#!/usr/bin/env python3
"""Direct-argv entry point for OCI-layout or signed-release verification."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from planeon_distribution.canonical import encode
from planeon_distribution.cli import main as layout_main
from planeon_distribution.signing import SigningError, _read_verified_release, check_tenant_trust, trust_set_inside


def signed_release(argv: list[str]) -> int:
    """verify signed-release DIRECTORY VERIFICATION_TIME --tenant-trust PATH. A missing argument exits 2 before any
    file is read; the release's own keys count only when the tenant's set holds them."""
    parser = argparse.ArgumentParser(prog="harness-bundlectl verify signed-release", allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("verification_time")
    parser.add_argument("--tenant-trust", required=True, type=Path)
    arguments = parser.parse_args(argv)
    try:
        if trust_set_inside(arguments.tenant_trust, arguments.directory):
            raise SigningError("TRUST_SET_INSIDE_RELEASE")
        result, approval, embedded = _read_verified_release(arguments.directory, arguments.verification_time)
        check_tenant_trust(result, approval, embedded, arguments.tenant_trust, arguments.verification_time)
    except SigningError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    sys.stdout.buffer.write(encode(result))
    return 0


def main(argv: list[str]) -> int:
    # A first argument of signed-release always selects that form; it never falls through to the layout check.
    if argv and argv[0] == "signed-release":
        return signed_release(argv[1:])
    return layout_main(["verify", *argv])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
