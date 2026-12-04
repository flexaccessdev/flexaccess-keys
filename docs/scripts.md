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
generate-auth-key [COMMENT] [-o FILE [--force]] [--json]
show-auth-key --private-key-file FILE [-c COMMENT | --fingerprint] [--json]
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

Write a private key file with mode `0600` and append its authorized-key entry:

```bash
node flexaccess-keys.mjs generate-auth-key "alice laptop" --output client.key
node flexaccess-keys.mjs show-auth-key --private-key-file client.key >> authorized_keys
```

Print the fingerprint a client pins to authenticate a server holding a key:

```bash
node flexaccess-keys.mjs show-auth-key --private-key-file server.key --fingerprint
```

Swap `node flexaccess-keys.mjs` for `uv run flexaccess-keys.py`; nothing else
changes. Without `--output`, the key file goes to stdout. `--output` refuses to
overwrite an existing file unless you pass `--force`, which replaces the file
atomically. `--json` prints machine-readable output:

```bash
node flexaccess-keys.mjs generate-auth-key "build server" --json
# {"authorized_key":"mldsa87-pub:... build server","private_key":"mldsa87-sec:..."}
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

Each recipe below makes the same tokens using only the underlying tools. Use
one when you are building key generation into your own tooling and would rather
not ship a script. The private token is the 32-byte FIPS 204 seed and the
public token the 2592-byte public key, both as unpadded URL-safe base64 (`+` →
`-`, `/` → `_`, trailing `=` removed); see [key-format.md](key-format.md) for
the full format.

Every recipe derives the public key the same way: wrap the seed in the 22-byte
PKCS#8 header of an ML-DSA-87 key in seed form (RFC 9881) and let the tool
expand it.

### OpenSSL

Requires OpenSSL 3.5 or newer (ML-DSA support).

#### Generate a key pair

A random 32-byte seed is the private key; the public key is derived from it.
The last 2592 bytes of the SubjectPublicKeyInfo DER are the raw public key.

```bash
umask 077  # the key file below is created private
seed=$(openssl rand 32 | openssl base64 -A | tr '+/' '-_' | tr -d '=')
pub=$(
  {
    printf '\x30\x34\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x04\x22\x80\x20'
    printf '%s=' "$seed" | tr '_-' '/+' | openssl base64 -d -A
  } | openssl pkey -inform DER -pubout -outform DER | tail -c 2592 \
    | openssl base64 -A | tr '+/' '-_' | tr -d '='
)
```

To write a private-key file the tooling parses (only the token line is
required; `#` header lines are optional). Unlike the binary, the `>`
redirection overwrites an existing file, so pick a path that is not in use:

```bash
{
  echo "# ML-DSA-87 authentication key"
  echo "# Created: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# Public key: mldsa87-pub:$pub alice laptop"
  echo "mldsa87-sec:$seed"
} > client.key
```

#### Derive the public token from an existing private token

The equivalent of `show-auth-key`. A 32-byte seed always encodes to 43 base64
characters, so exactly one `=` restores the padding for decoding.

```bash
tok=$(grep -m 1 '^[[:space:]]*mldsa87-sec:' client.key | tr -d '[:space:]')
pub=$(
  {
    printf '\x30\x34\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x04\x22\x80\x20'
    printf '%s=' "${tok#mldsa87-sec:}" | tr '_-' '/+' | openssl base64 -d -A
  } | openssl pkey -inform DER -pubout -outform DER | tail -c 2592 \
    | openssl base64 -A | tr '+/' '-_' | tr -d '='
)
echo "mldsa87-pub:$pub"
```

### Node.js

The built-in `node:crypto` module supports ML-DSA from Node.js 24.6 with no
third-party packages, and its JWK export fields (`priv` for the seed, `pub` for
the public key) are already unpadded URL-safe base64 — the token encoding. Use
Node.js 24.6 or newer, or 26 or newer (25 is end-of-life), as the
`flexaccess-keys.mjs` script requires.

#### Generate a key pair

```bash
node -e '
const { generateKeyPairSync } = require("node:crypto");
const { privateKey } = generateKeyPairSync("ml-dsa-87");
const jwk = privateKey.export({ format: "jwk" });
console.log("mldsa87-sec:" + jwk.priv);
console.log("mldsa87-pub:" + jwk.pub);
'
```

#### Derive the public token from an existing private token

As with OpenSSL, rebuild the PKCS#8 DER around the decoded seed and let the
platform derive the public half:

```js
const { createPrivateKey, createPublicKey } = require("node:crypto");
const { readFileSync } = require("node:fs");

const tok = readFileSync("client.key", "utf8")
  .split("\n")
  .map((line) => line.trim())
  .find((line) => line && !line.startsWith("#"));

const der = Buffer.concat([
  Buffer.from("3034020100300b060960864801650304031304228020", "hex"),
  Buffer.from(tok.replace("mldsa87-sec:", ""), "base64url"),
]);
const privateKey = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
const publicJwk = createPublicKey(privateKey).export({ format: "jwk" });
console.log("mldsa87-pub:" + publicJwk.pub);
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

#### Generate a key pair

Save as `generate.py`:

```python
import base64
import secrets
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

def token(prefix, raw):
    return prefix + base64.urlsafe_b64encode(raw).decode().rstrip("=")

seed = secrets.token_bytes(32)
public = MLDSA87PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()

print(token("mldsa87-sec:", seed))
print(token("mldsa87-pub:", public))
```

#### Derive the public token from an existing private token

Save as `derive.py` and run the same way:

```python
import base64
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

with open("client.key") as file:
    tok = next(
        line
        for line in map(str.strip, file)
        if line and not line.startswith("#")
    )

seed = base64.urlsafe_b64decode(tok.removeprefix("mldsa87-sec:") + "=")
public = MLDSA87PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
print("mldsa87-pub:" + base64.urlsafe_b64encode(public).decode().rstrip("="))
```

## Cross-checking

Any tool can confirm a key made by another. For example:

```bash
node flexaccess-keys.mjs show-auth-key --private-key-file client.key
flexaccess-keys show-auth-key --private-key-file client.key
```

Every tool prints the same entry for the same key file. The entry starts with
the `mldsa87-pub:` token, followed by the comment from the key file's
`# Public key:` header, if there is one.
