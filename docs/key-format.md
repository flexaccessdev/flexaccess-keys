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
mldsa87-sec:<base64url(32-byte FIPS 204 key-generation seed ‖ 4-byte checksum)>
mldsa87-pub:<base64url(2592-byte ML-DSA-87 public key)>
```

The private token holds the seed ξ that FIPS 204 `ML-DSA.KeyGen_internal`
expands into the key pair, the same seed form RFC 9881 uses in PKCS#8,
followed by the seed's [checksum](#checksums); its encoded portion is always
48 characters. The public token holds the raw 2592-byte public key `pk`; its
encoded portion is always 3456 characters. Parsers must reject tokens with a
missing or unknown prefix, non-base64url characters, a decoded length other
than 36 (private) or 2592 (public) bytes, or, in a private token, a checksum
that does not match. Signatures are 4627 bytes.

The public token is for programs: it is what a peer sends on the wire next to
its signature. It is too long to copy by hand, so no file a person edits holds
one, and the commands print none: people name public keys by their SHA-384
([Public key IDs and fingerprints](#public-key-ids-and-fingerprints)).

## Checksums

A person copies two values into a configuration by hand: a private token and a
[public key ID](#public-key-ids-and-fingerprints). Each ends in a 4-byte
checksum, so that a mistyped one is refused where it is read, with an error
that says so, instead of being taken for another key:

```text
checksum = first 4 bytes of SHA-384(prefix ‖ payload)
token    = prefix ‖ base64url(payload ‖ checksum)
```

`prefix` is the token's prefix as ASCII with its colon, `mldsa87-sec:` or
`mldsa87-id:`, and `payload` is the bytes the token carries: the 32-byte seed,
or the 48-byte SHA-384 of the public key. The payload and the checksum are
encoded together as one run of base64url. A parser must recompute the checksum
and reject a token that carries a different one. Because the prefix is hashed,
a checksum made for one kind of token is not valid in the other.

A token with a character added or dropped has the wrong length. One with
characters changed or swapped is accepted only if its 32 checksum bits happen
to match, a chance of 1 in 2^32. The checksum guards against mistakes, not
against forgery: anyone can compute it, so a token that passes was copied
whole, and is worth what its source is worth.

The server fingerprint and the public token carry no checksum, as their
OpenSSH counterparts, a `SHA256:` fingerprint and a public key line, carry
none. A mistyped fingerprint names no key, so the client refuses the server it
was meant to pin; the public token is never typed.

## Public key IDs and fingerprints

A public key is named by the SHA-384 of its raw 2592-byte encoding. The hash is
written with one of two prefixes, one per role, so that a value made for one
role is refused in the other:

```text
mldsa87-id:<base64url(48-byte hash ‖ 4-byte checksum)>    a public key ID: a server lists its clients
SHA384:<base64url(48-byte hash)>                          a server fingerprint: a client pins its server
```

Both forms of one key carry the same hash, as unpadded base64url. The server
fingerprint's encoded portion is always 64 characters. The public key ID adds
the hash's [checksum](#checksums): its encoded portion is always 70
characters, the first 64 of which are the fingerprint's. A server accepts a
client's full public key only if the key's public key ID is in the server's
[authorized-clients document](#authorized-clients-document); a client accepts
a server's full public key only if it hashes to the server fingerprint the
client pinned. A key has no role of its own: any key can be listed, pinned or
both. The server fingerprint also names a key in logs and UIs. SHA-384 is a
hash CNSA 2.0 approves, and naming a key by its hash is as strong as naming it
by the full key, because the hash's second-preimage resistance holds against
quantum attackers too.

Parsers must reject a missing or different prefix, non-base64url characters,
a decoded length other than 52 bytes (public key ID) or 48 bytes (server
fingerprint), or a public key ID whose checksum does not match. The last of a
public key ID's 70 characters encodes four unused bits, which must be zero: it
is `A`, `Q`, `g` or `w`, and any other is rejected. A `SHA256:`
fingerprint is not one, a public key ID is refused where a server fingerprint
is expected, and a server fingerprint is refused in an authorized-clients
document.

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

A key has no role of its own, but a key file is written for one. The
canonical private-key file holds the private token and, above it, the one
form of the key's hash its role uses, each on a line of its own, with `#`
lines explaining them. A client's key file holds the public key ID:

```text
# ML-DSA-87 client authentication key
# Created: <RFC 3339 UTC instant, e.g. 2026-12-03T19:00:00Z>
#
# Public key ID: to authorize this client, add this line to a server's
# authorized-clients file, optionally followed by a space and a comment
# naming the client (such as "alice laptop").
mldsa87-id:<hash and checksum>
#
# Private key, keep secret:
mldsa87-sec:<private seed and checksum>
```

A server's key file holds the server fingerprint:

```text
# ML-DSA-87 server authentication key
# Created: <RFC 3339 UTC instant, e.g. 2026-12-03T19:00:00Z>
#
# Server fingerprint: this server's clients pin this line.
SHA384:<hash>
#
# Private key, keep secret:
mldsa87-sec:<private seed and checksum>
```

Neither file holds the other role's form, so the only hash in a key file is
the one its owner hands out. The other form can still be derived from the
private token, for a key that serves in both roles.

No value line carries anything else, so a person copies any one whole by
selecting its line, and a program finds any one by its prefix. A client key
file's `mldsa87-id:` line on its own is a valid
[authorized-clients](#authorized-clients-document) entry. The file holds no
[comment](#comments): a comment names a client in the authorized-clients
document of whoever accepts it, and is written there.

A parser reads both files with one set of rules, and does not tell a client's
key file from a server's. It also reads a file that holds both hash lines,
which releases before 0.3.0 wrote.

Parsing rules:

- Each line is trimmed of surrounding whitespace.
- Blank lines and lines starting with `#` are ignored.
- Every remaining line starts with `mldsa87-sec:`, `mldsa87-id:` or
  `SHA384:`; any other line is an error. They may appear in any order.
- Exactly one `mldsa87-sec:` line must remain; zero or more than one is an
  error. It must hold nothing after its token.
- At most one `mldsa87-id:` line and at most one `SHA384:` line may
  remain, and each must hold nothing after its value. Each must name the public
  key derived from the private token; one naming a different key, such as one
  left stale after the private token was replaced, is an error.
- The `#` lines and both hash lines are optional: a file containing only the
  bare `mldsa87-sec:` token is valid, and so is one holding either hash line
  or both.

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
mldsa87-id:<hash and checksum> alice laptop
mldsa87-id:<hash and checksum> build server
mldsa87-id:<hash and checksum>
```

Parsing rules:

- Each line is trimmed; blank lines and lines starting with `#` are ignored.
- The first whitespace-delimited field is the client's `mldsa87-id:`
  public key ID; everything after it, trimmed, is the entry's comment
  (possibly empty).
- An invalid public key ID or comment is an error that names the source and
  line number. A public key ID whose checksum does not match, which was
  mistyped, is invalid, and so is a server fingerprint or a public token in
  place of the public key ID.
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
