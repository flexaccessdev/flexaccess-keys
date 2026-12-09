#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=50.0.0"]
# ///
"""Generate and inspect FlexAccess ML-DSA-87 authentication keys with Python 3.11
or newer (any non-end-of-life release).

Usage:
  uv run flexaccess-keys.py generate-client-key [-o FILE [--force]] [--json]
  uv run flexaccess-keys.py generate-server-key [-o FILE [--force]] [--json]
  uv run flexaccess-keys.py show-client-key --private-key-file FILE [--json]
  uv run flexaccess-keys.py show-server-key --private-key-file FILE [--json]

A client's key is named by its public key ID, which a server lists among its
authorized clients; a server's key by its server fingerprint, which its
clients pin. Each command gives only the one its role uses.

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
PUBLIC_KEY_ID_PREFIX = "mldsa87-id:"
FINGERPRINT_PREFIX = "SHA384:"
# A private token and a public key ID end in a checksum: the first bytes of
# the SHA-384 of the token's prefix and the bytes it protects.
CHECKSUM_LENGTH = 4
# A 32-byte seed and its checksum encode to exactly 48 characters.
KEY_B64URL = re.compile(r"[A-Za-z0-9_-]{48}")
# A SHA-384 hash is 48 bytes, which encode to exactly 64 characters.
HASH_B64URL = re.compile(r"[A-Za-z0-9_-]{64}")
# The hash and its checksum encode to 70 characters; the last one carries
# four zero bits.
ID_B64URL = re.compile(r"[A-Za-z0-9_-]{69}[AQgw]")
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


def checked_token(prefix, payload):
    """A checksummed token: the prefix, then the payload and its checksum as
    one run of unpadded base64url."""
    checksum = hashlib.sha384(prefix.encode() + payload).digest()[:CHECKSUM_LENGTH]
    return prefix + b64url(payload + checksum)


def checked_payload(token, prefix, pattern, length, what, invalid):
    """The bytes a checksummed token protects. The errors never echo the
    token: it may be a private key."""
    encoded = token[len(prefix):]
    if not pattern.fullmatch(encoded):
        characters = -((length + CHECKSUM_LENGTH) * 4 // -3)
        raise invalid(
            f"{what} must be {characters} base64url characters encoding {length} bytes "
            f"and a {CHECKSUM_LENGTH}-byte checksum"
        )
    payload = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))[:length]
    if checked_token(prefix, payload) != token:
        raise invalid(f"{what} checksum does not match: check it for a mistyped character")
    return payload


def key_ids(private_key):
    """The SHA-384 of the raw public key, written two ways: with a checksum
    after PUBLIC_KEY_ID_PREFIX as the public key ID a server's
    authorized-clients file holds, and after FINGERPRINT_PREFIX as the server
    fingerprint clients pin."""
    raw = private_key.public_key().public_bytes_raw()
    digest = hashlib.sha384(raw).digest()
    return checked_token(PUBLIC_KEY_ID_PREFIX, digest), FINGERPRINT_PREFIX + b64url(digest)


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


def key_file(role, created, name, private_token):
    """A key file for `role`, "client" or "server", holding the one name of
    the key that role uses: a client's public key ID or a server's
    fingerprint."""
    if role == "client":
        explanation = (
            "# Public key ID: to authorize this client, add this line to a server's\n"
            "# authorized-clients file, optionally followed by a space and a comment\n"
            '# naming the client (such as "alice laptop").\n'
        )
    else:
        explanation = "# Server fingerprint: this server's clients pin this line.\n"
    return (
        f"# ML-DSA-87 {role} authentication key\n"
        f"# Created: {created}\n"
        "#\n"
        f"{explanation}"
        f"{name}\n"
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


def generate_key(args):
    if args.force and args.output is None:
        raise CliError("--force requires --output")
    # The private key is stored as its FIPS 204 seed.
    seed = secrets.token_bytes(32)
    private_key = private_key_from_seed(seed)
    private_token = checked_token(PRIVATE_PREFIX, seed)
    public_key_id, fingerprint = key_ids(private_key)

    if args.json:
        # Fields in the binary's order, which sorts them.
        if args.role == "client":
            value = {"private_key": private_token, "public_key_id": public_key_id}
        else:
            value = {"fingerprint": fingerprint, "private_key": private_token}
        print(dump_json(value))
        return

    created = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    name = public_key_id if args.role == "client" else fingerprint
    content = key_file(args.role, created, name, private_token)
    if args.output is None or args.output == "-":
        sys.stdout.write(content)
    else:
        write_private_key_file(os.path.expanduser(args.output), content, args.force)


def show_key(args):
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
    # key line and at most one public key ID line and one fingerprint line,
    # in any order. Split on LF only (like the reference parser) so a stray CR
    # stays inside its line and is rejected, rather than silently starting a
    # new line.
    kinds = (
        (PRIVATE_PREFIX, "private key"),
        (PUBLIC_KEY_ID_PREFIX, "public key ID"),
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
                f"'{PUBLIC_KEY_ID_PREFIX}' public key ID or a "
                f"'{FINGERPRINT_PREFIX}' fingerprint"
            )
        if kind in found:
            raise invalid(f"multiple {kind} lines")
        found[kind] = line

    private_line = found.get("private key")
    if private_line is None:
        raise CliError(f"No authentication private key found in {path}")
    seed = checked_payload(private_line, PRIVATE_PREFIX, KEY_B64URL, 32, "Private key", invalid)
    public_key_id, fingerprint = key_ids(private_key_from_seed(seed))

    for kind, expected in (("public key ID", public_key_id), ("server fingerprint", fingerprint)):
        line = found.get(kind)
        if line is None:
            continue
        if any(char in WHITESPACE for char in line):
            raise invalid(f"the {kind} line must hold nothing else")
        if kind == "public key ID":
            checked_payload(line, PUBLIC_KEY_ID_PREFIX, ID_B64URL, 48, "Public key ID", invalid)
        elif not HASH_B64URL.fullmatch(line[len(FINGERPRINT_PREFIX):]):
            raise invalid("Key fingerprint must be 64 base64url characters encoding 48 bytes")
        if line != expected:
            raise invalid(
                f"{kind} line {line} does not match the private key, whose {kind} is "
                f"{expected}"
            )

    if args.role == "client":
        print(dump_json({"public_key_id": public_key_id}) if args.json else public_key_id)
    else:
        print(dump_json({"fingerprint": fingerprint}) if args.json else fingerprint)


def parser():
    root = argparse.ArgumentParser(
        prog="flexaccess-keys.py",
        description="Manage shared FlexAccess ML-DSA-87 authentication keys",
    )
    commands = root.add_subparsers(dest="command", metavar="COMMAND", required=True)

    roles = (
        (
            "client",
            "the public key ID a server lists among its authorized clients",
            "public key ID",
            "Print a client private key file's public key ID, to add to a server's "
            "authorized-clients file",
        ),
        (
            "server",
            "the server fingerprint its clients pin",
            "server fingerprint",
            "Print a server private key file's server fingerprint, for its clients to pin",
        ),
    )
    for role, generates, name, shows in roles:
        generate = commands.add_parser(
            f"generate-{role}-key",
            help=f"Generate a {role}'s ML-DSA-87 authentication private key, with {generates}",
        )
        output = generate.add_mutually_exclusive_group()
        output.add_argument(
            "-o", "--output", help='Path where the private key file is saved ("-" means stdout)'
        )
        output.add_argument(
            "--json", action="store_true", help=f"Print the {name} and private key as JSON"
        )
        generate.add_argument(
            "--force", action="store_true", help="Overwrite an existing output file"
        )
        generate.set_defaults(run=generate_key, role=role)

    for role, generates, name, shows in roles:
        show = commands.add_parser(f"show-{role}-key", help=shows)
        show.add_argument(
            "--private-key-file",
            required=True,
            help="Path to the ML-DSA-87 authentication private key file",
        )
        show.add_argument("--json", action="store_true", help=f"Print the {name} as JSON")
        show.set_defaults(run=show_key, role=role)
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
