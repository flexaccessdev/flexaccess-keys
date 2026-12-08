# FlexAccess authentication key format

This document is the normative specification of the shared ML-DSA-87
authentication key format. `flexaccess-keys` is the canonical implementation;
consumers (such as tunnel-rs) must treat this repository as the single source
of truth for key encoding, key files, and authorized-clients documents, and
must not reimplement them.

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

The public token is for programs: it is what a peer sends on the wire next to
its signature. It is too long to copy by hand, so no file a person edits holds
one, and the commands print none: people name public keys by their SHA-384
([Public key IDs and fingerprints](#public-key-ids-and-fingerprints)).

## Public key IDs and fingerprints

A public key is named by the SHA-384 of its raw 2592-byte encoding, written as
unpadded base64url; the encoded hash is always 64 characters. The hash is
written with one of two prefixes, one per role, so that a value made for one
role is refused in the other:

```text
mldsa87-sha384:<hash>    a public key ID: a server lists its clients
SHA384:<hash>            a server fingerprint: a client pins its server
```

Both forms of one key carry the same hash. A server accepts a client's full
public key only if the key's public key ID is in the server's
[authorized-clients document](#authorized-clients-document); a client accepts a
server's full public key only if it hashes to the server fingerprint the
client pinned. A key has no role of its own: any key can be listed, pinned or
both. The server fingerprint also names a key in logs and UIs. SHA-384 is a
hash CNSA 2.0 approves, and naming a key by its hash is as strong as naming it
by the full key, because the hash's second-preimage resistance holds against
quantum attackers too.

Parsers must reject a missing or different prefix, non-base64url characters,
or a decoded length other than 48 bytes. A `SHA256:` fingerprint is not one,
a public key ID is refused where a server fingerprint is expected, and a
server fingerprint is refused in an authorized-clients document.

A hash match proves only that a key is the one the entry or pin names, so it
is worth what its source is worth. A client must obtain the server fingerprint
from a source it already trusts — its own configuration, set by the server's
operator out of band — never from the connection it is checking: a key and
hash learned together from an unauthenticated peer are an attacker-chosen pair
that matches by construction. The same holds for a server's
authorized-clients document. Matching is also not authentication: the verifier must then check,
under the matched key, the peer's signature over the application's
authentication transcript bound to that connection, so that a peer merely
presenting someone else's public key is refused. (SSH separates the same two
steps: SSHFP records are trusted only when DNSSEC-validated, RFC 4255 §4, and
the host key is accepted only once it has signed the key exchange hash,
RFC 4253 §8.)

## Private-key file

A key file does not know whether it will be a client's or a server's, so the
canonical private-key file holds both forms of the key's hash and its private
token, each on a line of its own, with `#` lines explaining them:

```text
# ML-DSA-87 authentication key
# Created: <RFC 3339 UTC instant, e.g. 2026-12-03T19:00:00Z>
#
# Public key ID: to authorize this key, add this line to a server's
# authorized-clients file, optionally followed by a space and a comment
# naming the client (such as "alice laptop").
mldsa87-sha384:<hash>
#
# Server fingerprint: if this is a server's key, its clients pin this line.
SHA384:<hash>
#
# Private key, keep secret:
mldsa87-sec:<private seed>
```

No value line carries anything else, so a person copies any one whole by
selecting its line, and a program finds any one by its prefix. The
`mldsa87-sha384:` line on its own is a valid
[authorized-clients](#authorized-clients-document) entry. The file holds no
[comment](#comments): a comment names a client in the authorized-clients
document of whoever accepts it, and is written there.

Parsing rules:

- Each line is trimmed of surrounding whitespace.
- Blank lines and lines starting with `#` are ignored.
- Every remaining line starts with `mldsa87-sec:`, `mldsa87-sha384:` or
  `SHA384:`; any other line is an error. They may appear in any order.
- Exactly one `mldsa87-sec:` line must remain; zero or more than one is an
  error.
- At most one `mldsa87-sha384:` line and at most one `SHA384:` line may
  remain, and each must hold nothing after the hash. Each must name the public
  key derived from the private token; one naming a different key, such as one
  left stale after the private token was replaced, is an error.
- The `#` lines and both hash lines are optional: a file containing only the
  bare `mldsa87-sec:` token is valid.

Files are created with mode `0600` on Unix, are not overwritten unless the
caller forces it, and forced overwrites replace the target atomically.

## Comments

A comment is free-form UTF-8 that names a client in an authorized-clients
entry, as in OpenSSH `authorized_keys` files; it only labels the client for
people, and nothing verifies it. Comments are trimmed of surrounding whitespace and must
not contain CR or LF. An empty comment is valid.

## Authorized-clients document

An authorized-clients document lists the clients an application accepts, one
entry per line:

```text
# clients: a public key ID, then an optional comment
mldsa87-sha384:<hash> alice laptop
mldsa87-sha384:<hash> build server
mldsa87-sha384:<hash>
```

Parsing rules:

- Each line is trimmed; blank lines and lines starting with `#` are ignored.
- The first whitespace-delimited field is the client's `mldsa87-sha384:`
  public key ID; everything after it, trimmed, is the entry's comment
  (possibly empty).
- An invalid public key ID or comment is an error that names the source and
  line number. A server fingerprint or a public token in place of the public
  key ID is invalid.
- If the same key appears on multiple lines, the last entry wins.

A peer that authenticates sends its full public key with its signature. The
application verifies the signature under that key, then accepts the peer only
if the key's ID has an entry; the entry's comment names the peer in logs.
Each entry is worth what its source is worth
([Public key IDs and fingerprints](#public-key-ids-and-fingerprints)).

## Signing

The key format carries no message framing. Each application defines its own
domain-separated transcript and passes those bytes to the raw sign/verify
operations; two applications sharing a key can never accept each other's
signatures as long as their domains differ. Signing is pure ML-DSA with an
empty FIPS 204 context string, and hedged (randomized): two signatures of one
message differ, and both verify.
