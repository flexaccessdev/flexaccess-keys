#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=50.0.0"]
# ///
"""Generate and inspect FlexAccess ML-DSA-87 authentication keys with Python 3.11
or newer (any non-end-of-life release).

Usage:
  uv run flexaccess-keys.py generate-auth-key [-o FILE [--force]] [--json]
  uv run flexaccess-keys.py show-auth-key --private-key-file FILE [--fingerprint] [--json]

`uv run` installs the `cryptography` dependency declared above into a
throwaway environment. Without uv, run it with `python3` after
`pip install 'cryptography>=50.0.0'`.

Commands, flags, and output match the flexaccess-keys binary; see
https://github.com/flexaccessdev/flexaccess-keys/blob/main/docs/key-format.md
"""

import sys

# The oldest Python release line that still receives security updates. Checked
# before anything else so older interpreters get a clear message.
MIN_PYTHON = (3, 11)
if sys.version_info < MIN_PYTHON:
    sys.exit(
        "Error: Python {}.{} or newer is required (found {}); older releases are "
        "end-of-life and no longer receive security updates".format(
            *MIN_PYTHON, sys.version.split()[0]
        )
    )

import argparse
import base64
import datetime
import hashlib
import importlib.metadata
import json
import os
import re
import secrets

# Keep in sync with the inline metadata above. Every cryptography release
# before this one has a published security advisory. `uv run` enforces the
# floor itself; this check covers running the script with a plain `python3`.
MIN_CRYPTOGRAPHY = (50, 0, 0)
INSTALL_HINT = "run this script with `uv run`, or `pip install 'cryptography>=50.0.0'` first"


def installed_version(distribution):
    try:
        version = importlib.metadata.version(distribution)
    except importlib.metadata.PackageNotFoundError:
        return None, None
    parts = re.match(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", version)
    return version, tuple(int(part or 0) for part in parts.groups()) if parts else ()


cryptography_version, cryptography_parts = installed_version("cryptography")
if cryptography_version is None:
    sys.exit(f"Error: the 'cryptography' package is required; {INSTALL_HINT}")
if cryptography_parts < MIN_CRYPTOGRAPHY:
    sys.exit(
        f"Error: cryptography {cryptography_version} has known security "
        f"vulnerabilities; {INSTALL_HINT}"
    )

from cryptography.exceptions import UnsupportedAlgorithm  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey  # noqa: E402

PRIVATE_PREFIX = "mldsa87-sec:"
AUTHORIZED_KEY_PREFIX = "mldsa87-sha384:"
FINGERPRINT_PREFIX = "SHA384:"
# 32 bytes encode to 43 characters; the last one carries two zero bits.
KEY_B64URL = re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")
# A SHA-384 hash is 48 bytes, which encode to exactly 64 characters.
HASH_B64URL = re.compile(r"[A-Za-z0-9_-]{64}")
# Whitespace as the reference parser (Rust's `char::is_whitespace`) sees it:
# Unicode White_Space. Python's str.strip() and str.isspace() also count
# U+001C..U+001F.
WHITESPACE = (
    "\t\n\v\f\r \x85\xa0\u1680"
    + "".join(map(chr, range(0x2000, 0x200B)))
    + "\u2028\u2029\u202f\u205f\u3000"
)


class CliError(Exception):
    pass


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def key_ids(private_key):
    """The SHA-384 of the raw public key, written two ways: after
    AUTHORIZED_KEY_PREFIX as the entry a server's authorized-keys file
    holds, and after FINGERPRINT_PREFIX as the server fingerprint clients
    pin."""
    raw = private_key.public_key().public_bytes_raw()
    digest = b64url(hashlib.sha384(raw).digest())
    return AUTHORIZED_KEY_PREFIX + digest, FINGERPRINT_PREFIX + digest


def private_key_from_seed(seed):
    """Expand a FIPS 204 seed. A `cryptography` linked against a system OpenSSL
    without ML-DSA cannot; the wheels on PyPI can."""
    try:
        return MLDSA87PrivateKey.from_seed_bytes(seed)
    except UnsupportedAlgorithm:
        raise CliError(
            f"this cryptography {cryptography_version} build has no ML-DSA-87 support; "
            f"{INSTALL_HINT}"
        )


def key_file(created, authorized_key, fingerprint, private_token):
    return (
        "# ML-DSA-87 authentication key\n"
        f"# Created: {created}\n"
        "#\n"
        "# Authorized-keys entry: to authorize this key, add this line to a server's\n"
        "# authorized-keys file, optionally followed by a space and a comment naming\n"
        '# the key (such as "alice laptop").\n'
        f"{authorized_key}\n"
        "#\n"
        "# Server fingerprint: if this is a server's key, its clients pin this line.\n"
        f"{fingerprint}\n"
        "#\n"
        "# Private key, keep secret:\n"
        f"{private_token}\n"
    )


def dump_json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def write_and_sync(path, content):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    if hasattr(os, "fchmod"):
        # The creation mode is filtered by the umask; set 0600 explicitly.
        os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as file:
        file.write(content)
        file.flush()
        os.fsync(file.fileno())


def write_private_key_file(path, content, force):
    """Create the file with mode 0600, never overwriting unless forced; forced
    overwrites replace the target atomically via a temporary file."""
    directory, name = os.path.split(path)
    try:
        if directory:
            os.makedirs(directory, exist_ok=True)
        if not force:
            try:
                write_and_sync(path, content)
            except FileExistsError:
                raise CliError(f"File already exists: {path}. Use --force to overwrite.")
            return
        temp = os.path.join(directory, f".{name}.{secrets.token_urlsafe(8)}.tmp")
        try:
            write_and_sync(temp, content)
            os.replace(temp, path)
        except BaseException:
            try:
                os.unlink(temp)
            except OSError:
                pass
            raise
    except OSError as error:
        raise CliError(f"Failed to write private key file {path}: {error.strerror}")


def generate_auth_key(args):
    if args.force and args.output is None:
        raise CliError("--force requires --output")
    # The private key is stored as its FIPS 204 seed.
    seed = secrets.token_bytes(32)
    private_key = private_key_from_seed(seed)
    private_token = PRIVATE_PREFIX + b64url(seed)
    authorized_key, fingerprint = key_ids(private_key)

    if args.json:
        print(
            dump_json(
                {
                    "authorized_key": authorized_key,
                    "fingerprint": fingerprint,
                    "private_key": private_token,
                }
            )
        )
        return

    created = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    content = key_file(created, authorized_key, fingerprint, private_token)
    if args.output is None or args.output == "-":
        sys.stdout.write(content)
    else:
        write_private_key_file(os.path.expanduser(args.output), content, args.force)


def show_auth_key(args):
    path = os.path.expanduser(args.private_key_file)
    try:
        with open(path, "rb") as file:
            raw = file.read()
    except OSError as error:
        raise CliError(f"Failed to read private key file {path}: {error.strerror}")
    try:
        content = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise CliError(
            f"Failed to read private key file {path}: stream did not contain valid UTF-8"
        )
    def invalid(message):
        return CliError(f"Invalid authentication private key in {path}: {message}")

    # Besides `#` lines and blank lines, a key file holds exactly one private
    # key line and at most one authorized-key line and one fingerprint line,
    # in any order. Split on LF only (like the reference parser) so a stray CR
    # stays inside its line and is rejected, rather than silently starting a
    # new line.
    kinds = (
        (PRIVATE_PREFIX, "private key"),
        (AUTHORIZED_KEY_PREFIX, "authorized-keys entry"),
        (FINGERPRINT_PREFIX, "server fingerprint"),
    )
    found = {}
    for line in (line.strip(WHITESPACE) for line in content.split("\n")):
        if not line or line.startswith("#"):
            continue
        # Never echo an unrecognized line: it may be a mangled secret.
        kind = next((kind for prefix, kind in kinds if line.startswith(prefix)), None)
        if kind is None:
            raise invalid(
                f"a line is none of a '{PRIVATE_PREFIX}' private key, a "
                f"'{AUTHORIZED_KEY_PREFIX}' authorized-keys entry or a "
                f"'{FINGERPRINT_PREFIX}' fingerprint"
            )
        if kind in found:
            raise invalid(f"multiple {kind} lines")
        found[kind] = line

    private_line = found.get("private key")
    if private_line is None:
        raise CliError(f"No authentication private key found in {path}")
    encoded = private_line[len(PRIVATE_PREFIX):]
    if not KEY_B64URL.fullmatch(encoded):
        raise invalid("ML-DSA-87 private key must be 43 base64url characters encoding 32 bytes")
    seed = base64.urlsafe_b64decode(encoded + "=")
    authorized_key, fingerprint = key_ids(private_key_from_seed(seed))

    checks = (
        ("authorized-keys entry", AUTHORIZED_KEY_PREFIX, "Authorized key", authorized_key),
        ("server fingerprint", FINGERPRINT_PREFIX, "Key fingerprint", fingerprint),
    )
    for kind, prefix, what, expected in checks:
        line = found.get(kind)
        if line is None:
            continue
        if any(char in WHITESPACE for char in line):
            raise invalid(f"the {kind} line must hold nothing else")
        if not HASH_B64URL.fullmatch(line[len(prefix):]):
            raise invalid(f"{what} must be 64 base64url characters encoding 48 bytes")
        if line != expected:
            raise invalid(
                f"{kind} line {line} does not match the private key, whose {kind} is "
                f"{expected}"
            )

    if args.fingerprint:
        print(dump_json({"fingerprint": fingerprint}) if args.json else fingerprint)
    else:
        print(dump_json({"authorized_key": authorized_key}) if args.json else authorized_key)


def parser():
    root = argparse.ArgumentParser(
        prog="flexaccess-keys.py",
        description="Manage shared FlexAccess ML-DSA-87 authentication keys",
    )
    commands = root.add_subparsers(dest="command", metavar="COMMAND", required=True)

    generate = commands.add_parser(
        "generate-auth-key", help="Generate an ML-DSA-87 authentication private key"
    )
    output = generate.add_mutually_exclusive_group()
    output.add_argument(
        "-o", "--output", help='Path where the private key file is saved ("-" means stdout)'
    )
    output.add_argument(
        "--json",
        action="store_true",
        help="Print the authorized-keys entry, server fingerprint and private key as JSON",
    )
    generate.add_argument(
        "--force", action="store_true", help="Overwrite an existing output file"
    )
    generate.set_defaults(run=generate_auth_key)

    show = commands.add_parser(
        "show-auth-key",
        help="Print a private key file's authorized-keys entry, to add to a server's authorized-keys file",
    )
    show.add_argument(
        "--private-key-file",
        required=True,
        help="Path to the ML-DSA-87 authentication private key file",
    )
    show.add_argument(
        "--fingerprint",
        action="store_true",
        help="Print the key's server fingerprint, which clients pin, instead of its "
        "authorized-keys entry",
    )
    show.add_argument(
        "--json",
        action="store_true",
        help="Print the authorized-keys entry (or server fingerprint) as JSON",
    )
    show.set_defaults(run=show_auth_key)
    return root


def main():
    args = parser().parse_args()
    try:
        args.run(args)
    except CliError as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
