# Generating keys with scripts

You can generate FlexAccess keys without installing anything. The
[`scripts/`](../scripts) directory has two standalone scripts. Each one is a
single file and a full alternative to the `flexaccess-keys` binary:

| Script | Requires | Run with |
| --- | --- | --- |
| [`flexaccess-keys.mjs`](../scripts/flexaccess-keys.mjs) | Node.js 24.6+ or 26+ (built-in `node:crypto` only) | `node flexaccess-keys.mjs` |
| [`flexaccess-keys.py`](../scripts/flexaccess-keys.py) | Python 3.11+ and [`cryptography`](https://pypi.org/project/cryptography/) | `uv run flexaccess-keys.py` |

Both have the binary's commands and flags, and they write the same
key-file format:

```text
generate-client-key [-o FILE [--force]] [--json]
generate-server-key [-o FILE [--force]] [--json]
show-client-key --private-key-file FILE [--json]
show-server-key --private-key-file FILE [--json]
```

The `client` commands give a key's `mldsa87-id:` public key ID, which a server
lists among its authorized clients. The `server` commands give its `SHA384:`
server fingerprint, which the server's clients pin.

So a key made by either script can be read by the binary, by the Rust library,
and by the other script. The same goes the other way.

## Getting a script

Each script is published next to the binary installers:

```bash
curl -fsSLO https://flexaccessdev.github.io/flexaccess-keys/flexaccess-keys.mjs
curl -fsSLO https://flexaccessdev.github.io/flexaccess-keys/flexaccess-keys.py
```

On Windows PowerShell:

```powershell
Invoke-WebRequest https://flexaccessdev.github.io/flexaccess-keys/flexaccess-keys.mjs -OutFile flexaccess-keys.mjs
```

You can also copy the files from a checkout of this repository. The scripts are
short; read the one you use before generating keys with it.

## Usage

Write a client's private key file with mode `0600` and append its public key
ID to a server's authorized-clients file (a space and a comment naming the client may
follow it):

```bash
node flexaccess-keys.mjs generate-client-key --output client.key &&
  id=$(node flexaccess-keys.mjs show-client-key --private-key-file client.key) &&
  printf '\n%s\n' "$id" >> authorized_clients
```

The same in PowerShell (Windows PowerShell 5.1 or PowerShell 7):

```powershell
node flexaccess-keys.mjs generate-client-key --output client.key
if ($?) {
  $id = node flexaccess-keys.mjs show-client-key --private-key-file client.key
  if ($?) { Add-Content -Path authorized_clients -Value "`n$id" }
}
```

Write a server's private key file and print the server fingerprint its clients
pin:

```bash
node flexaccess-keys.mjs generate-server-key --output server.key &&
  node flexaccess-keys.mjs show-server-key --private-key-file server.key
```

Swap `node flexaccess-keys.mjs` for `uv run flexaccess-keys.py`; nothing else
changes. Without `--output`, the key file goes to stdout. `--output` refuses to
overwrite an existing file unless you pass `--force`, which replaces the file
atomically. `--json` prints machine-readable output:

```bash
node flexaccess-keys.mjs generate-client-key --json
# {"private_key":"mldsa87-sec:...","public_key_id":"mldsa87-id:..."}
node flexaccess-keys.mjs generate-server-key --json
# {"fingerprint":"SHA384:...","private_key":"mldsa87-sec:..."}
```

Notes per script:

- **Node.js:** needs no packages and runs on any platform Node supports,
  including Windows. Node.js 22 has no ML-DSA, so it cannot run the script.
- **Python:** the script declares its dependency inline
  ([PEP 723](https://peps.python.org/pep-0723/)), so `uv run` installs
  `cryptography` into a throwaway environment. Without
  [uv](https://docs.astral.sh/uv/), `pip install 'cryptography>=50.0.0'` and run
  `python3 flexaccess-keys.py`. ML-DSA needs a `cryptography` built with it, as
  the PyPI wheels are; a distribution package linked against an older system
  OpenSSL may not be, and the script says so.

## Doing it by hand

Each recipe below makes the same private token, public key ID and
server fingerprint using only the underlying tools. Use one when you are
building key generation into your own tooling and would rather not ship a
script. The recipes show both forms of the hash; keep the one the key's role
uses, the public key ID for a client's key or the server fingerprint for a
server's. The private token is the 32-byte FIPS 204 seed followed by its 4-byte
checksum, as unpadded URL-safe base64 (`+` → `-`, `/` → `_`, trailing `=`
removed). The SHA-384 of the 2592-byte public key, encoded the same way,
follows `SHA384:` in the server fingerprint; followed by its own checksum, it
follows `mldsa87-id:` in the public key ID. A checksum is the first 4 bytes of
the SHA-384 of the token's prefix and the bytes the token carries. See
[key-format.md](key-format.md) for the full format.

Every recipe derives the public key the same way: wrap the seed in the 22-byte
PKCS#8 header of an ML-DSA-87 key in seed form (RFC 9881) and let the tool
expand it.

### OpenSSL

Requires OpenSSL 3.5 or newer (ML-DSA support) and Bash.

Both recipes use this function, which writes a checksummed token: the prefix,
then the bytes on its input and their checksum as one run of base64.

```bash
token() {
  local raw
  raw=$(openssl base64 -A) && printf '%s' "$1" && {
    printf '%s' "$raw" | openssl base64 -d -A
    { printf '%s' "$1"; printf '%s' "$raw" | openssl base64 -d -A; } \
      | openssl dgst -sha384 -binary | head -c 4
  } | openssl base64 -A | tr '+/' '-_' | tr -d '='
}
```

#### Generate a key

A random 32-byte seed is the private key. The last 2592 bytes of the
SubjectPublicKeyInfo DER derived from it are the raw public key, which is
hashed. `pipefail`, set inside the command substitution only, makes a failed
`openssl` step fail the assignment; without it, `openssl dgst` would hash
empty input and print a valid-looking hash.

```bash
umask 077  # the key file below is created private
sec=$(openssl rand 32 | token mldsa87-sec:)
hash=$(
  set -o pipefail
  {
    printf '\x30\x34\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x04\x22\x80\x20'
    printf '%s' "${sec#mldsa87-sec:}" | tr '_-' '/+' | openssl base64 -d -A | head -c 32
  } | openssl pkey -inform DER -pubout -outform DER | tail -c 2592 \
    | openssl dgst -sha384 -binary | openssl base64 -A
) || { hash=; echo "Error: could not derive the public key" >&2; false; }
```

`$hash` is the SHA-384 as standard base64: 48 bytes encode to 64 characters
with no padding, so translating `+` and `/` to `-` and `_` gives the hash as
the server fingerprint writes it.

To write a client's private-key file the tooling parses (only the private
token line is required; the `#` lines and the hash line are optional). Unlike
the binary, the `>` redirection overwrites an existing file, so pick a path
that is not in use:

```bash
[ -n "$hash" ] && {
  echo "# ML-DSA-87 client authentication key"
  echo "# Created: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "$(printf '%s' "$hash" | openssl base64 -d -A | token mldsa87-id:)"
  echo "$sec"
} > client.key
```

A server's key file holds the server fingerprint in place of the public key
ID:

```bash
[ -n "$hash" ] && {
  echo "# ML-DSA-87 server authentication key"
  echo "# Created: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "SHA384:$(printf '%s' "$hash" | tr '+/' '-_')"
  echo "$sec"
} > server.key
```

#### Derive the hash from an existing private token

The equivalent of `show-client-key` (the `mldsa87-id:` line) and of
`show-server-key` (the `SHA384:` line). The seed and its checksum encode to exactly 48 base64
characters, so there is no padding to restore; the seed is the first 32 of the
36 bytes. Writing the seed out as a token again and comparing checks the
checksum, so a mistyped key is reported instead of being read as another key.

```bash
tok=$(grep -m 1 '^[[:space:]]*mldsa87-sec:' client.key | tr -d '[:space:]')
seed() {
  printf '%s' "${tok#mldsa87-sec:}" | tr '_-' '/+' | openssl base64 -d -A | head -c 32
}
if [ "$(seed | token mldsa87-sec:)" != "$tok" ]; then
  echo "Error: the private key in client.key is mistyped" >&2
  false
elif hash=$(
  set -o pipefail
  {
    printf '\x30\x34\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x04\x22\x80\x20'
    seed
  } | openssl pkey -inform DER -pubout -outform DER | tail -c 2592 \
    | openssl dgst -sha384 -binary | openssl base64 -A
); then
  echo "$(printf '%s' "$hash" | openssl base64 -d -A | token mldsa87-id:)"
  echo "SHA384:$(printf '%s' "$hash" | tr '+/' '-_')"
else
  echo "Error: could not derive the public key from client.key" >&2
  false
fi
```

### Node.js

The built-in `node:crypto` module supports ML-DSA from Node.js 24.6 with no
third-party packages, and its JWK export fields (`priv` for the seed, `pub` for
the public key) are unpadded URL-safe base64. Use Node.js 24.6 or newer, or 26
or newer (25 is end-of-life), as the `flexaccess-keys.mjs` script requires.

#### Generate a key

`token` writes a checksummed token: the prefix, then the payload and its
checksum as one run of base64url.

```bash
node -e '
const { createHash, generateKeyPairSync } = require("node:crypto");
const sha384 = (...parts) =>
  parts.reduce((hash, part) => hash.update(part), createHash("sha384")).digest();
const token = (prefix, payload) =>
  prefix +
  Buffer.concat([payload, sha384(prefix, payload).subarray(0, 4)]).toString("base64url");

const { privateKey } = generateKeyPairSync("ml-dsa-87");
const jwk = privateKey.export({ format: "jwk" });
const hash = sha384(Buffer.from(jwk.pub, "base64url"));
console.log(token("mldsa87-id:", hash));
console.log("SHA384:" + hash.toString("base64url"));
console.log(token("mldsa87-sec:", Buffer.from(jwk.priv, "base64url")));
'
```

#### Derive the hash from an existing private token

As with OpenSSL, rebuild the PKCS#8 DER around the decoded seed and let the
platform derive the public half. Writing the seed out as a token again and
comparing checks the checksum:

```js
const { createHash, createPrivateKey, createPublicKey } = require("node:crypto");
const { readFileSync } = require("node:fs");
const sha384 = (...parts) =>
  parts.reduce((hash, part) => hash.update(part), createHash("sha384")).digest();
const token = (prefix, payload) =>
  prefix +
  Buffer.concat([payload, sha384(prefix, payload).subarray(0, 4)]).toString("base64url");

const tok = readFileSync("client.key", "utf8")
  .split("\n")
  .map((line) => line.trim())
  .find((line) => line.startsWith("mldsa87-sec:"));
const seed = Buffer.from(tok.slice("mldsa87-sec:".length), "base64url").subarray(0, 32);
if (token("mldsa87-sec:", seed) !== tok) {
  throw new Error("the private key in client.key is mistyped");
}

const der = Buffer.concat([
  Buffer.from("3034020100300b060960864801650304031304228020", "hex"),
  seed,
]);
const privateKey = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
const publicJwk = createPublicKey(privateKey).export({ format: "jwk" });
const hash = sha384(Buffer.from(publicJwk.pub, "base64url"));
console.log(token("mldsa87-id:", hash));
console.log("SHA384:" + hash.toString("base64url"));
```

### Python

Requires Python 3.11 or newer, the oldest release line that still receives
security updates, and the
[`cryptography`](https://pypi.org/project/cryptography/) package (50.0.0 or
newer, built with ML-DSA as the PyPI wheels are); the standard library alone
cannot do ML-DSA. With [uv](https://docs.astral.sh/uv/) the scripts below run
in a throwaway environment without touching the system Python:

```bash
uv run --with 'cryptography>=50.0.0' generate.py
```

Or with an explicit virtual environment:

```bash
uv venv
uv pip install 'cryptography>=50.0.0'
uv run generate.py
```

#### Generate a key

Save as `generate.py`. `token` writes a checksummed token: the prefix, then
the payload and its checksum as one run of base64url.

```python
import base64
import hashlib
import secrets
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")

def token(prefix, payload):
    checksum = hashlib.sha384(prefix.encode() + payload).digest()[:4]
    return prefix + b64url(payload + checksum)

seed = secrets.token_bytes(32)
public = MLDSA87PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()

digest = hashlib.sha384(public).digest()
print(token("mldsa87-id:", digest))
print("SHA384:" + b64url(digest))
print(token("mldsa87-sec:", seed))
```

#### Derive the hash from an existing private token

Save as `derive.py` and run the same way. Writing the seed out as a token
again and comparing checks the checksum:

```python
import base64
import hashlib
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")

def token(prefix, payload):
    checksum = hashlib.sha384(prefix.encode() + payload).digest()[:4]
    return prefix + b64url(payload + checksum)

with open("client.key") as file:
    tok = next(line for line in map(str.strip, file) if line.startswith("mldsa87-sec:"))

try:
    seed = base64.urlsafe_b64decode(tok.removeprefix("mldsa87-sec:"))[:32]
except ValueError:  # not a whole number of base64 groups
    seed = b""
if token("mldsa87-sec:", seed) != tok:
    raise SystemExit("Error: the private key in client.key is mistyped")

public = MLDSA87PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
digest = hashlib.sha384(public).digest()
print(token("mldsa87-id:", digest))
print("SHA384:" + b64url(digest))
```

## Cross-checking

Any tool can confirm a key made by another. For example:

```bash
node flexaccess-keys.mjs show-client-key --private-key-file client.key
flexaccess-keys show-client-key --private-key-file client.key
```

Every tool prints the same `mldsa87-id:` public key ID (and, with
`show-server-key`, the same `SHA384:` server fingerprint) for the same key
file.
