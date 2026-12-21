# flexaccess-keys

Shared ML-DSA-87 authentication key format for FlexAccess applications, with a
Rust library, a CLI binary, and standalone Node.js and Python scripts
for generating keys.

This repository is the canonical home for:

- the app-independent `mldsa87-sec:` private-key and `mldsa87-pub:` public-key
  tokens, `mldsa87-id:` public key IDs and `SHA384:` server
  fingerprints;
- generated client and server private-key files and SSH-like
  authorized-clients files;
- key generation, parsing, derivation, raw signing, and verification;
- common `generate-client-key`, `generate-server-key`, `show-client-key` and
  `show-server-key` command behavior, provided by both the `flexaccess-keys`
  binary and standalone Node.js and Python scripts.

Application authentication protocols are intentionally out of scope. A
consumer must define its own domain-separated signed message and wire protocol;
the library only signs or verifies the bytes supplied by that consumer.

## Key format

[docs/key-format.md](docs/key-format.md) is the normative specification;
consumers must not reimplement the format. Keys are ML-DSA-87 (FIPS 204), the
CNSA 2.0 signature algorithm; there is no other algorithm. Both tokens are
unpadded URL-safe base64: the private token is the 32-byte FIPS 204 seed and
a checksum, the public token the 2592-byte public key:

```text
mldsa87-sec:<private seed and checksum>
mldsa87-pub:<public key>
```

The 3468-character public token is for programs: a peer sends it on the wire
with its signature. People name a key by the base64url SHA-384 of its public
key instead, with a prefix for each role so that one is refused where the
other belongs:

```text
mldsa87-id:<hash and checksum>    a public key ID: a server lists its clients
SHA384:<hash>                     a server fingerprint: a client pins its server
```

The private token and the public key ID, the two values copied into a
configuration by hand, each end in a 4-byte checksum: a mistyped one is
refused where it is read, with an error that says so. The server fingerprint
has none, as an OpenSSH fingerprint has none.

A key has no role of its own, but a key file is generated for one, and holds
only the form that role uses. A client's key file holds its public key ID:

```text
# ML-DSA-87 client authentication key
# Created: 2026-12-03T19:00:00Z
#
# Public key ID: to authorize this client, add this line to a server's
# authorized-clients file, optionally followed by a space and a comment
# naming the client (such as "alice laptop").
mldsa87-id:<hash and checksum>
#
# Private key, keep secret:
mldsa87-sec:<private seed and checksum>
```

A server's key file holds its server fingerprint:

```text
# ML-DSA-87 server authentication key
# Created: 2026-12-03T19:00:00Z
#
# Server fingerprint: this server's clients pin this line.
SHA384:<hash>
#
# Private key, keep secret:
mldsa87-sec:<private seed and checksum>
```

Each value is on a line of its own, so it can be copied by selecting its
line.

An authorized-clients document contains one `mldsa87-id:` public key ID
per line, optionally followed by a comment naming the client. Blank lines and `#` comments
are ignored:

```text
mldsa87-id:<hash and checksum> alice laptop
mldsa87-id:<hash and checksum> build server
mldsa87-id:<hash and checksum>
```

A peer presents its full public key; an application accepts it when the key
is listed (or, for a server, matches the pinned fingerprint) and the peer's
signature verifies under that key.

Private key files created with `--output` use mode `0600` on Unix.

## Generating keys

Use whichever tool you already have. The `flexaccess-keys` binary and the
standalone scripts have the same commands, flags, and output, so a key made
with one works with all the others.

| Tool | Requires | Command |
| --- | --- | --- |
| `flexaccess-keys` binary | nothing | `flexaccess-keys` |
| [`flexaccess-keys.mjs`](scripts/flexaccess-keys.mjs) | Node.js 24.6+ or 26+, no packages | `node flexaccess-keys.mjs` |
| [`flexaccess-keys.py`](scripts/flexaccess-keys.py) | Python 3.11+ and `cryptography` | `uv run flexaccess-keys.py` |

### Binary

The binary has no runtime dependencies. It is also the Rust library's
reference implementation (see [Library](#library)).

**Linux & macOS:**

```bash
curl -sSL https://flexaccessdev.github.io/flexaccess-keys/install.sh | bash
```

**Windows:**

```powershell
irm https://flexaccessdev.github.io/flexaccess-keys/install.ps1 | iex
```

This puts `flexaccess-keys` in your `PATH`.

<details>
<summary>Advanced binary installation options</summary>

Install a specific release:

```bash
# Linux/macOS
curl -sSL https://flexaccessdev.github.io/flexaccess-keys/install.sh | bash -s v0.3.2
```

```powershell
# Windows
& ([scriptblock]::Create((irm https://flexaccessdev.github.io/flexaccess-keys/install.ps1))) v0.3.2
```

By default the installer pulls the latest stable release. Use `--prerelease`
on Linux/macOS or `-PreRelease` on Windows to install the newest prerelease.

> **Note:** Prerelease artifacts may not include Windows binaries. If one is
> unavailable, use a stable release or build from source.

Build from source with Cargo:

```bash
cargo install --git https://github.com/flexaccessdev/flexaccess-keys --features cli \
  flexaccess-keys
```

Or run from a local checkout without installing:

```bash
cargo run --release --features cli -- generate-client-key > client.key
cargo run --release --features cli -- show-client-key --private-key-file client.key
```

</details>

### Scripts

Each script is one self-contained file you can read before running. There is
nothing to install: download the one that fits your machine and run it.

**Node.js:**

```bash
curl -fsSLO https://flexaccessdev.github.io/flexaccess-keys/flexaccess-keys.mjs
node flexaccess-keys.mjs generate-client-key --output client.key &&
  id=$(node flexaccess-keys.mjs show-client-key --private-key-file client.key) &&
  printf '\n%s\n' "$id" >> authorized_clients
```

**Python:**

```bash
curl -fsSLO https://flexaccessdev.github.io/flexaccess-keys/flexaccess-keys.py
uv run flexaccess-keys.py generate-client-key --output client.key &&
  id=$(uv run flexaccess-keys.py show-client-key --private-key-file client.key) &&
  printf '\n%s\n' "$id" >> authorized_clients
```

[uv](https://docs.astral.sh/uv/) reads the dependency declared in the script and
installs `cryptography` in a throwaway environment. Without uv, run
`pip install 'cryptography>=50.0.0'` and then use `python3 flexaccess-keys.py`.

Both scripts run on Linux, macOS, and Windows. On Windows, use
`Invoke-WebRequest -OutFile` in place of `curl -fsSLO` if `curl` is not
available. The commands above are for Bash; in PowerShell (Windows PowerShell
5.1 or PowerShell 7), generate and authorize a client's key with:

```powershell
node flexaccess-keys.mjs generate-client-key --output client.key
if ($?) {
  $id = node flexaccess-keys.mjs show-client-key --private-key-file client.key
  if ($?) { Add-Content -Path authorized_clients -Value "`n$id" }
}
```

For Python, replace `node flexaccess-keys.mjs` with `uv run flexaccess-keys.py`.

See [Make keys without installing](https://flexaccess.dev/keys/scripts) on
the website for how the scripts work and for copy-paste recipes that build the
same keys inside your own tooling.

## Commands

The examples below use the binary. They work unchanged with any of the scripts:
replace `flexaccess-keys` with `node flexaccess-keys.mjs` or
`uv run flexaccess-keys.py`.

There is a pair of commands for each role, and each gives only the name of the
key that role uses:

| | Client | Server |
| --- | --- | --- |
| Generate a key | `generate-client-key` | `generate-server-key` |
| Print its name | `show-client-key` | `show-server-key` |
| The name | `mldsa87-id:` public key ID, which the server lists | `SHA384:` server fingerprint, which clients pin |

Generate a client's key and authorize it on a server:

```bash
# Authorize the new key, with an optional comment naming the client. Each step runs only
# if the one before succeeded, so an existing client.key, which generation
# refuses to overwrite, is not authorized in its place. The append starts with a
# newline in case the file's last line has none.
flexaccess-keys generate-client-key --output client.key &&
  id=$(flexaccess-keys show-client-key --private-key-file client.key) &&
  printf '\n%s alice laptop\n' "$id" >> authorized_clients

# Print a client key's public key ID
flexaccess-keys show-client-key --private-key-file client.key
# mldsa87-id:...

# Structured generation for automation
flexaccess-keys generate-client-key --json
# {"private_key":"mldsa87-sec:...","public_key_id":"mldsa87-id:..."}
```

Generate a server's key and get the fingerprint its clients pin:

```bash
flexaccess-keys generate-server-key --output server.key

# The server fingerprint a client pins to authenticate a server holding this key
flexaccess-keys show-server-key --private-key-file server.key
# SHA384:...

# Structured generation for automation
flexaccess-keys generate-server-key --json
# {"fingerprint":"SHA384:...","private_key":"mldsa87-sec:..."}
```

Like `age-keygen`, `generate-client-key` and `generate-server-key` write a
self-describing private-key file to stdout by default: the key's public key
ID (client) or server fingerprint (server) on its own line above the private
token. Use `--output client.key` to create the private-key file with mode
`0600` on Unix instead; add `--force` to replace an existing file. Successful
generation writes nothing to stderr. `--json` writes the same two values to
stdout as one JSON object without creating a file.

`show-client-key` derives the key's `mldsa87-id:` public key ID from the
private key and writes it to stdout (`.public_key_id` with `--json`): the
key's owner hands it to a server's operator, who adds it to the server's
authorized-clients file. `show-server-key` derives the key's `SHA384:` server
fingerprint the same way (`.fingerprint` with `--json`): a server's operator
hands it to clients, which pin it to authenticate the server. Stderr is
reserved for errors in every mode.

Both `show` commands read any private-key file, whichever role it was
generated for, because a key has no role of its own. For a key that serves in
both roles, generate it for one and print the other name with the other
`show` command.

## Library

The crate is not on crates.io; depend on the Git repository, pinned to a
release tag:

```toml
[dependencies]
flexaccess-keys = { git = "https://github.com/flexaccessdev/flexaccess-keys", tag = "v0.3.2", default-features = false }
```

### Features

The default feature set is empty so library consumers compile only the key
format, ML-DSA-87 operations, secure randomness, and file handling they use.
ML-DSA-87 comes from AWS-LC through `aws-lc-rs`, which builds AWS-LC's C code
for the target.

The library is key management and nothing else: the key format, reading keys
and authorized-clients files, signing and verifying. What the CLI adds, the
text of a generated key file, writing it to disk and what each command prints,
is in the binary and is no part of the library's API.

The primary API consists of:

- `PrivateKey`: generate, parse, serialize, derive a public key, and sign an
  application-defined message;
- `PrivateKey::check_token`: whether a text is a private token, without
  expanding its key;
- `Error`: why something was refused or failed, with a variant or a kind for
  each failure a caller may need to tell from another. `TokenError` says which
  token was refused and how (another prefix, not base64url, another length, a
  checksum that does not match because it was mistyped, the key's other name,
  or bytes that are no public key); `KeyFileError` says how a key file was
  refused, which line, and why that line was not read; the other variants are
  an authorized-clients entry with its line number, a file that could not be
  read, and a fault of the system or of AWS-LC that says nothing about the
  key. `Error::token_error` gives the refused token wherever it was read, on
  its own, in a key file or in an authorized-clients entry. These enums are
  `#[non_exhaustive]`, so a patch release can add to them;
- `PublicKey`: parse, serialize, derive its ID and fingerprint, and verify a
  signature;
- `PublicKeyId`: a public key's SHA-384 as a checksummed `mldsa87-id:` public
  key ID, which a server lists; parse and display it, and check whether it
  names a given public key;
- `Fingerprint`: the same SHA-384 as a `SHA384:` server fingerprint, which
  clients pin; parse and display it, and check whether it names a given
  public key;
- `AuthorizedClient` and `AuthorizedClients`: authorized-clients entries (a
  public key ID and a comment), parsing, and lookup by public key;
- private-key and authorized-clients file loaders.

The optional `cli` feature builds the standalone binary, with its Clap parser
and JSON output; the default library feature set is empty.

## Versioning

Versions follow Cargo's semver rules for 0.x. A patch release (0.1.0 to 0.1.1)
is backward compatible with every earlier release of its minor version: the
public Rust API, key files, public key IDs and server fingerprints that
earlier releases wrote, and the CLI's and scripts' commands, flags and
output all keep working. A minor release (0.1.x to 0.2.0) may break any of
them, with no compatibility path for what it changes.

## Consumers

- [flexaccess-iroh](https://github.com/flexaccessdev/flexaccess-iroh) builds
  its mutual, session-bound ML-DSA-87 authentication transcript on this crate
  and re-exports it, so its consumers parse, sign and verify keys with the
  version the transcript uses.
- [ezvpn](https://github.com/flexaccessdev/ezvpn),
  [flextunnel](https://github.com/flexaccessdev/flextunnel) and
  [tunnel-rs](https://github.com/flexaccessdev/tunnel-rs) authenticate both
  ends with keys in this format through flexaccess-iroh, each with its own
  domain-separation context.

## License

MIT — see [LICENSE](LICENSE).
