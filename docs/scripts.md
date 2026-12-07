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
generate-auth-key [-o FILE [--force]] [--json]
show-auth-key --private-key-file FILE [--fingerprint] [--json]
```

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

Write a private key file with mode `0600` and append its authorized-keys entry
to a server's authorized-keys file (a space and a comment naming the key may
follow it):

```bash
node flexaccess-keys.mjs generate-auth-key --output client.key &&
  entry=$(node flexaccess-keys.mjs show-auth-key --private-key-file client.key) &&
  printf '\n%s\n' "$entry" >> authorized_keys
```

The same in PowerShell (Windows PowerShell 5.1 or PowerShell 7):

```powershell
node flexaccess-keys.mjs generate-auth-key --output client.key
if ($LASTEXITCODE -eq 0) { $entry = node flexaccess-keys.mjs show-auth-key --private-key-file client.key }
if ($LASTEXITCODE -eq 0) { Add-Content -Path authorized_keys -Value "`n$entry" }
```

Print the server fingerprint a client pins to authenticate a server holding a
key:

```bash
node flexaccess-keys.mjs show-auth-key --private-key-file server.key --fingerprint
```

Swap `node flexaccess-keys.mjs` for `uv run flexaccess-keys.py`; nothing else
changes. Without `--output`, the key file goes to stdout. `--output` refuses to
overwrite an existing file unless you pass `--force`, which replaces the file
atomically. `--json` prints machine-readable output:

```bash
node flexaccess-keys.mjs generate-auth-key --json
# {"authorized_key":"mldsa87-sha384:...","fingerprint":"SHA384:...","private_key":"mldsa87-sec:..."}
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

Each recipe below makes the same private token, authorized-keys entry and
server fingerprint using only the underlying tools. Use one when you are
building key generation into your own tooling and would rather not ship a
script. The private token is the 32-byte FIPS 204 seed, as unpadded URL-safe
base64 (`+` → `-`, `/` → `_`, trailing `=` removed). The SHA-384 of the
2592-byte public key, encoded the same way, follows `mldsa87-sha384:` in the
authorized-keys entry and `SHA384:` in the server fingerprint. See
[key-format.md](key-format.md) for the full format.

Every recipe derives the public key the same way: wrap the seed in the 22-byte
PKCS#8 header of an ML-DSA-87 key in seed form (RFC 9881) and let the tool
expand it.

### OpenSSL

Requires OpenSSL 3.5 or newer (ML-DSA support).

#### Generate a key

A random 32-byte seed is the private key. The last 2592 bytes of the
SubjectPublicKeyInfo DER derived from it are the raw public key, which is
hashed. `pipefail`, set inside the command substitution only, makes a failed
`openssl` step fail the assignment; without it, `openssl dgst` would hash
empty input and print a valid-looking hash.

```bash
umask 077  # the key file below is created private
seed=$(openssl rand 32 | openssl base64 -A | tr '+/' '-_' | tr -d '=')
hash=$(
  set -o pipefail
  {
    printf '\x30\x34\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x04\x22\x80\x20'
    printf '%s=' "$seed" | tr '_-' '/+' | openssl base64 -d -A
  } | openssl pkey -inform DER -pubout -outform DER | tail -c 2592 \
    | openssl dgst -sha384 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '='
) || { hash=; echo "Error: could not derive the public key" >&2; false; }
```

To write a private-key file the tooling parses (only the private token line is
required; the `#` lines and both hash lines are optional). Unlike the
binary, the `>` redirection overwrites an existing file, so pick a path that is
not in use:

```bash
[ -n "$hash" ] && {
  echo "# ML-DSA-87 authentication key"
  echo "# Created: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "mldsa87-sha384:$hash"
  echo "SHA384:$hash"
  echo "mldsa87-sec:$seed"
} > client.key
```

#### Derive the hash from an existing private token

The equivalent of `show-auth-key` (and, with `SHA384:`, of its
`--fingerprint`). A 32-byte seed always encodes to 43 base64
characters, so exactly one `=` restores the padding for decoding.

```bash
tok=$(grep -m 1 '^[[:space:]]*mldsa87-sec:' client.key | tr -d '[:space:]')
if hash=$(
  set -o pipefail
  {
    printf '\x30\x34\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x04\x22\x80\x20'
    printf '%s=' "${tok#mldsa87-sec:}" | tr '_-' '/+' | openssl base64 -d -A
  } | openssl pkey -inform DER -pubout -outform DER | tail -c 2592 \
    | openssl dgst -sha384 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '='
); then
  echo "mldsa87-sha384:$hash"
  echo "SHA384:$hash"
else
  echo "Error: could not derive the public key from client.key" >&2
  false
fi
```

### Node.js

The built-in `node:crypto` module supports ML-DSA from Node.js 24.6 with no
third-party packages, and its JWK export fields (`priv` for the seed, `pub` for
the public key) are already unpadded URL-safe base64 — the token encoding. Use
Node.js 24.6 or newer, or 26 or newer (25 is end-of-life), as the
`flexaccess-keys.mjs` script requires.

#### Generate a key

```bash
node -e '
const { createHash, generateKeyPairSync } = require("node:crypto");
const { privateKey } = generateKeyPairSync("ml-dsa-87");
const jwk = privateKey.export({ format: "jwk" });
const hash = createHash("sha384")
  .update(Buffer.from(jwk.pub, "base64url"))
  .digest("base64url");
console.log("mldsa87-sha384:" + hash);
console.log("SHA384:" + hash);
console.log("mldsa87-sec:" + jwk.priv);
'
```

#### Derive the hash from an existing private token

As with OpenSSL, rebuild the PKCS#8 DER around the decoded seed and let the
platform derive the public half:

```js
const { createHash, createPrivateKey, createPublicKey } = require("node:crypto");
const { readFileSync } = require("node:fs");

const tok = readFileSync("client.key", "utf8")
  .split("\n")
  .map((line) => line.trim())
  .find((line) => line.startsWith("mldsa87-sec:"));

const der = Buffer.concat([
  Buffer.from("3034020100300b060960864801650304031304228020", "hex"),
  Buffer.from(tok.replace("mldsa87-sec:", ""), "base64url"),
]);
const privateKey = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
const publicJwk = createPublicKey(privateKey).export({ format: "jwk" });
const hash = createHash("sha384")
  .update(Buffer.from(publicJwk.pub, "base64url"))
  .digest("base64url");
console.log("mldsa87-sha384:" + hash);
console.log("SHA384:" + hash);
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

Save as `generate.py`:

```python
import base64
import hashlib
import secrets
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")

seed = secrets.token_bytes(32)
public = MLDSA87PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()

digest = b64url(hashlib.sha384(public).digest())
print("mldsa87-sha384:" + digest)
print("SHA384:" + digest)
print("mldsa87-sec:" + b64url(seed))
```

#### Derive the hash from an existing private token

Save as `derive.py` and run the same way:

```python
import base64
import hashlib
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

with open("client.key") as file:
    tok = next(line for line in map(str.strip, file) if line.startswith("mldsa87-sec:"))

seed = base64.urlsafe_b64decode(tok.removeprefix("mldsa87-sec:") + "=")
public = MLDSA87PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
digest = base64.urlsafe_b64encode(hashlib.sha384(public).digest()).decode().rstrip("=")
print("mldsa87-sha384:" + digest)
print("SHA384:" + digest)
```

## Cross-checking

Any tool can confirm a key made by another. For example:

```bash
node flexaccess-keys.mjs show-auth-key --private-key-file client.key
flexaccess-keys show-auth-key --private-key-file client.key
```

Every tool prints the same `mldsa87-sha384:` entry (and, with `--fingerprint`,
the same `SHA384:` server fingerprint) for the same key file.
