# FlexAccess authentication key format

This document is the normative specification of the shared ML-DSA-87
authentication key format. `flexaccess-keys` is the canonical implementation;
consumers (such as tunnel-rs) must treat this repository as the single source
of truth for key encoding, key files, and authorized-keys documents, and must
not reimplement them.

## Algorithm

Keys are ML-DSA-87 (FIPS 204), the signature algorithm of NSA's CNSA 2.0
suite. There is no other algorithm and no fallback: a token with any other
prefix, such as the earlier `ed25519-sec:` / `ed25519-pub:`, is not a key.

## Tokens

A key token is a prefix followed by raw bytes encoded as URL-safe base64
without padding (RFC 4648 §5, `=` removed):

```text
mldsa87-sec:<base64url(32-byte FIPS 204 key-generation seed)>
mldsa87-pub:<base64url(2592-byte ML-DSA-87 public key)>
```

The private token holds the seed ξ that FIPS 204 `ML-DSA.KeyGen_internal`
expands into the key pair, the same seed form RFC 9881 uses in PKCS#8; its
encoded portion is always 43 characters. The public token holds the raw
2592-byte public key `pk`; its encoded portion is always 3456 characters.
Parsers must reject tokens with a missing or unknown prefix, non-base64url
characters, or a decoded length other than 32 (private) or 2592 (public)
bytes. Signatures are 4627 bytes.

## Fingerprints

A public key's fingerprint is `SHA384:` followed by the unpadded base64url
SHA-384 of the raw 2592-byte public key; the encoded portion is always 64
characters. It names a key in logs and UIs, and it is what a peer *pins*: a
client that is given a server's fingerprint accepts the server's full public
key only if it hashes to that fingerprint. SHA-384 is the hash CNSA 2.0
specifies, and pinning a fingerprint is as strong as pinning the key, because
its second-preimage resistance holds against quantum attackers too. Parsers
must reject a missing or different prefix (a `SHA256:` fingerprint is not
one), non-base64url characters, or a decoded length other than 48 bytes.

A fingerprint match proves only that a key is the one the pin names, so the
pin is worth what its source is worth. A client must obtain the fingerprint
from a source it already trusts — its own configuration, set by the server's
operator out of band — never from the connection it is checking: a key and
fingerprint learned together from an unauthenticated peer are an
attacker-chosen pair that matches by construction. Matching is also not
authentication: the client must then verify, under the matched key, the
server's signature over the application's authentication transcript bound to
that connection, so that a peer merely presenting the server's public key is
refused. (SSH separates the same two steps: SSHFP records are trusted only
when DNSSEC-validated, RFC 4255 §4, and the host key is accepted only once it
has signed the key exchange hash, RFC 4253 §8.)

## Private-key file

The canonical private-key file is the private token preceded by three `#`
header lines:

```text
# ML-DSA-87 authentication key
# Created: <RFC 3339 UTC instant, e.g. 2026-12-03T19:00:00Z>
# Public key: mldsa87-pub:<public key> <comment>
mldsa87-sec:<private seed>
```

Parsing rules:

- Each line is trimmed of surrounding whitespace.
- Blank lines and lines starting with `#` are ignored.
- Exactly one key line must remain; zero or more than one is an error.
- The headers are optional: a file containing only the bare `mldsa87-sec:`
  token is valid.

When deriving an authorized-key entry from a private-key file, an explicitly
supplied comment always wins. Otherwise, a `# Public key:` header whose token
matches the public key derived from the private key contributes its trailing
comment; a header naming a different key (stale after the key line was
replaced) is ignored.

Files are created with mode `0600` on Unix, are not overwritten unless the
caller forces it, and forced overwrites replace the target atomically.

## Comments

A comment is free-form UTF-8 attached to a public key, as in OpenSSH
authorized-keys files. Comments are trimmed of surrounding whitespace and must
not contain CR or LF. An empty comment is valid.

## Authorized-keys document

An authorized-keys document lists the public keys an application accepts, one
entry per line:

```text
# clients
mldsa87-pub:<public key> alice laptop
mldsa87-pub:<public key> build server
```

Parsing rules:

- Each line is trimmed; blank lines and lines starting with `#` are ignored.
- The first whitespace-delimited field is the public-key token; everything
  after it, trimmed, is the entry's comment (possibly empty).
- An invalid token or comment is an error that names the source and line
  number.
- If the same public key appears on multiple lines, the last entry wins.

## Signing

The key format carries no message framing. Each application defines its own
domain-separated transcript and passes those bytes to the raw sign/verify
operations; two applications sharing a key can never accept each other's
signatures as long as their domains differ. Signing is pure ML-DSA with an
empty FIPS 204 context string, and hedged (randomized): two signatures of one
message differ, and both verify.
