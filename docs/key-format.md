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

The public token is for programs: it is what a peer sends on the wire next to
its signature. It is too long to copy by hand, so no file a person edits holds
one, and the commands print none: private-key files and authorized-keys
documents name public keys by [fingerprint](#fingerprints).

## Fingerprints

A public key's fingerprint is `SHA384:` followed by the unpadded base64url
SHA-384 of the raw 2592-byte public key; the encoded portion is always 64
characters. It names a key in logs, UIs, private-key files and
authorized-keys documents, and it is what a peer *pins*: a client that is
given a server's fingerprint accepts the server's full public key only if it
hashes to that fingerprint, and a server accepts a client's full public key
only if its fingerprint is in the server's authorized-keys document. SHA-384
is a hash CNSA 2.0 approves, and pinning a fingerprint is as strong as pinning
the key, because its second-preimage resistance holds against quantum
attackers too. Parsers must reject a missing or different prefix (a `SHA256:`
fingerprint is not one), non-base64url characters, or a decoded length other
than 48 bytes.

A fingerprint match proves only that a key is the one the pin names, so the
pin is worth what its source is worth. A client must obtain the fingerprint
from a source it already trusts — its own configuration, set by the server's
operator out of band — never from the connection it is checking: a key and
fingerprint learned together from an unauthenticated peer are an
attacker-chosen pair that matches by construction. The same holds for a
server's authorized-keys document. Matching is also not authentication: the
verifier must then check, under the matched key, the peer's signature over the
application's authentication transcript bound to that connection, so that a
peer merely presenting someone else's public key is refused. (SSH separates
the same two steps: SSHFP records are trusted only when DNSSEC-validated,
RFC 4255 §4, and the host key is accepted only once it has signed the key
exchange hash, RFC 4253 §8.)

## Private-key file

The canonical private-key file holds the key's fingerprint and its private
token, each on a line of its own, with `#` lines explaining them:

```text
# ML-DSA-87 authentication key
# Created: <RFC 3339 UTC instant, e.g. 2026-12-03T19:00:00Z>
#
# Fingerprint: to authorize this key, add this line to a server's
# authorized-keys file, optionally followed by a space and a comment naming
# the key (such as "alice laptop"). To pin this key, use the fingerprint.
SHA384:<fingerprint>
#
# Private key, keep secret:
mldsa87-sec:<private seed>
```

Neither value line carries anything else, so a person copies either one whole
by selecting its line, and a program finds either one by its prefix. The
fingerprint line on its own is a valid
[authorized-keys](#authorized-keys-document) entry. The file holds no
[comment](#comments): a comment names a key in the authorized-keys document
of whoever accepts it, and is written there.

Parsing rules:

- Each line is trimmed of surrounding whitespace.
- Blank lines and lines starting with `#` are ignored.
- Every remaining line starts with `mldsa87-sec:` or `SHA384:`; any other line
  is an error. The two may appear in either order.
- Exactly one `mldsa87-sec:` line must remain; zero or more than one is an
  error.
- At most one `SHA384:` line may remain, and it must be exactly a fingerprint,
  with nothing after it. It must be the fingerprint of the public key derived
  from the private token; one naming a different key, such as one left stale
  after the private token was replaced, is an error.
- The `#` lines and the fingerprint line are optional: a file containing only
  the bare `mldsa87-sec:` token is valid.

Files are created with mode `0600` on Unix, are not overwritten unless the
caller forces it, and forced overwrites replace the target atomically.

## Comments

A comment is free-form UTF-8 that names a key in an authorized-keys entry, as
in OpenSSH authorized-keys files; it only labels the key for people, and
nothing verifies it. Comments are trimmed of surrounding whitespace and must
not contain CR or LF. An empty comment is valid.

## Authorized-keys document

An authorized-keys document lists, by fingerprint, the public keys an
application accepts, one entry per line:

```text
# clients: a fingerprint, then an optional comment
SHA384:<fingerprint> alice laptop
SHA384:<fingerprint> build server
SHA384:<fingerprint>
```

Parsing rules:

- Each line is trimmed; blank lines and lines starting with `#` are ignored.
- The first whitespace-delimited field is the fingerprint; everything after
  it, trimmed, is the entry's comment (possibly empty).
- An invalid fingerprint or comment is an error that names the source and
  line number. A public token in place of the fingerprint is an invalid
  fingerprint.
- If the same fingerprint appears on multiple lines, the last entry wins.

A peer that authenticates sends its full public key with its signature. The
application verifies the signature under that key, then accepts the peer only
if the key's fingerprint has an entry; the entry's comment names the peer in
logs. Each entry is a pin, and is worth what its source is worth
([Fingerprints](#fingerprints)).

## Signing

The key format carries no message framing. Each application defines its own
domain-separated transcript and passes those bytes to the raw sign/verify
operations; two applications sharing a key can never accept each other's
signatures as long as their domains differ. Signing is pure ML-DSA with an
empty FIPS 204 context string, and hedged (randomized): two signatures of one
message differ, and both verify.
