//! Shared ML-DSA-87 authentication keys for FlexAccess applications.
//!
//! This crate owns the app-independent `mldsa87-sec:` / `mldsa87-pub:` key
//! format, `mldsa87-id:` public key IDs and `SHA384:` fingerprints,
//! client and server key-file rendering, authorized-clients parsing, and raw
//! signing and verification. Applications remain responsible for their own
//! domain-separated authentication transcripts and wire protocols.
//!
//! The two values a person copies into a configuration by hand, the private
//! token and the public key ID, each end in a [`CHECKSUM_LENGTH`]-byte
//! checksum, so a mistyped one is refused where it is read.
//!
//! ML-DSA-87 (FIPS 204) is the CNSA 2.0 signature algorithm. The private key
//! is stored as the 32-byte FIPS 204 key-generation seed, so a key file stays
//! one short line; the 2592-byte public key and the 4627-byte signatures are
//! the algorithm's fixed sizes. Signing and verification are AWS-LC's, through
//! `aws-lc-rs`.

use std::collections::HashMap;
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{Context, SHA384, digest};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, ParsedPublicKey, PqdsaKeyPair};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use zeroize::Zeroizing;

pub const PRIVATE_KEY_PREFIX: &str = "mldsa87-sec:";
pub const PUBLIC_KEY_PREFIX: &str = "mldsa87-pub:";
/// The FIPS 204 key-generation seed a private key is stored as.
pub const SEED_LENGTH: usize = 32;
pub const PUBLIC_KEY_LENGTH: usize = 2592;
pub const SIGNATURE_LENGTH: usize = 4627;
/// The checksum that ends a private token and a public key ID: the first
/// bytes of the SHA-384 of the token's prefix and the bytes it protects.
pub const CHECKSUM_LENGTH: usize = 4;

/// The prefix of a public key's [`Fingerprint`] as a server fingerprint,
/// which clients pin.
pub const FINGERPRINT_PREFIX: &str = "SHA384:";
/// The prefix of a [`PublicKeyId`], which a server keeps in its
/// authorized-clients file. It differs from [`FINGERPRINT_PREFIX`] so that
/// neither can be pasted in place of the other.
pub const PUBLIC_KEY_ID_PREFIX: &str = "mldsa87-id:";

pub type Seed = [u8; SEED_LENGTH];
pub type PublicKeyBytes = [u8; PUBLIC_KEY_LENGTH];

#[derive(Debug)]
pub enum Error {
    Invalid(String),

    ReadFile {
        kind: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },

    WriteFile {
        path: PathBuf,
        source: std::io::Error,
    },

    FileExists(PathBuf),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => formatter.write_str(message),
            Self::ReadFile { kind, path, source } => {
                write!(
                    formatter,
                    "Failed to read {kind} file {}: {source}",
                    path.display()
                )
            }
            Self::WriteFile { path, source } => write!(
                formatter,
                "Failed to write private key file {}: {source}",
                path.display()
            ),
            Self::FileExists(path) => write!(
                formatter,
                "File already exists: {}. Use --force to overwrite.",
                path.display()
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ReadFile { source, .. } | Self::WriteFile { source, .. } => Some(source),
            Self::Invalid(_) | Self::FileExists(_) => None,
        }
    }
}

/// Why a checksummed token, a private token or a public key ID, was not
/// read: [`kind`](Self::kind) tells one that was mistyped from text that is
/// not such a token at all. Its message never echoes the token or any
/// character of it: it may be a private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenError {
    kind: TokenErrorKind,
    message: String,
}

/// The two ways a checksummed token is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenErrorKind {
    /// Not a token of this kind: another prefix, characters that are not
    /// base64url, or another length.
    Malformed,
    /// A token of this kind whose checksum does not match: it was mistyped.
    Mistyped,
}

impl TokenError {
    pub fn kind(&self) -> TokenErrorKind {
        self.kind
    }

    fn malformed(message: String) -> Self {
        Self {
            kind: TokenErrorKind::Malformed,
            message,
        }
    }
}

impl fmt::Display for TokenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for TokenError {}

impl From<TokenError> for Error {
    fn from(error: TokenError) -> Self {
        Self::Invalid(error.message)
    }
}

/// The checksum of `payload` in a token that starts with `prefix`.
fn checksum(prefix: &str, payload: &[u8]) -> [u8; CHECKSUM_LENGTH] {
    let mut context = Context::new(&SHA384);
    context.update(prefix.as_bytes());
    context.update(payload);
    context.finish().as_ref()[..CHECKSUM_LENGTH]
        .try_into()
        .expect("SHA-384 is longer than the checksum")
}

/// Write a checksummed token: `prefix`, then `payload` and its checksum as
/// one run of unpadded base64url.
fn encode_checked(prefix: &str, payload: &[u8]) -> String {
    let mut bytes = Zeroizing::new(Vec::with_capacity(payload.len() + CHECKSUM_LENGTH));
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&checksum(prefix, payload));
    let mut token = String::from(prefix);
    BASE64.encode_string(bytes.as_slice(), &mut token);
    token
}

/// Read the `N` bytes a checksummed token protects. `what` names the token
/// in errors, which never echo it or any character of it: it may be a
/// private key.
fn decode_checked<const N: usize>(
    token: &str,
    prefix: &str,
    what: &str,
) -> std::result::Result<Zeroizing<[u8; N]>, TokenError> {
    let encoded = token
        .strip_prefix(prefix)
        .ok_or_else(|| TokenError::malformed(format!("{what} must start with '{prefix}'")))?;
    let bytes = Zeroizing::new(
        BASE64
            .decode(encoded)
            .map_err(|_| TokenError::malformed(format!("{what} is not valid base64url")))?,
    );
    if bytes.len() != N + CHECKSUM_LENGTH {
        return Err(TokenError::malformed(format!(
            "{what} must decode to {} bytes ({N} bytes and a {CHECKSUM_LENGTH}-byte checksum), \
             got {}",
            N + CHECKSUM_LENGTH,
            bytes.len()
        )));
    }
    let (payload, check) = bytes.split_at(N);
    if check != checksum(prefix, payload) {
        return Err(TokenError {
            kind: TokenErrorKind::Mistyped,
            message: format!("{what} checksum does not match: check it for a mistyped character"),
        });
    }
    let mut decoded = Zeroizing::new([0; N]);
    decoded.copy_from_slice(payload);
    Ok(decoded)
}

/// A validated ML-DSA-87 public key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey(Box<PublicKeyBytes>);

impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: PublicKeyBytes = bytes.try_into().map_err(|_| {
            Error::Invalid(format!(
                "ML-DSA-87 public key must be {PUBLIC_KEY_LENGTH} bytes, got {}",
                bytes.len()
            ))
        })?;
        ParsedPublicKey::new(&ML_DSA_87, bytes)
            .map_err(|error| Error::Invalid(format!("Invalid ML-DSA-87 public key: {error}")))?;
        Ok(Self(Box::new(bytes)))
    }

    pub fn as_bytes(&self) -> &PublicKeyBytes {
        &self.0
    }

    pub fn to_token(&self) -> String {
        format!("{PUBLIC_KEY_PREFIX}{}", BASE64.encode(self.as_bytes()))
    }

    /// The key's [`PublicKeyId`]: what its owner gives to a server, which
    /// lists it among its authorized clients.
    pub fn id(&self) -> PublicKeyId {
        PublicKeyId(self.fingerprint())
    }

    /// The key's [`Fingerprint`]: a short, stable name for logs and UIs,
    /// and what a peer pins in place of the 3468-character token.
    pub fn fingerprint(&self) -> Fingerprint {
        let hash: [u8; FINGERPRINT_LENGTH] = digest(&SHA384, self.as_bytes())
            .as_ref()
            .try_into()
            .expect("SHA-384 is 48 bytes");
        Fingerprint(hash)
    }

    /// Verify an ML-DSA-87 signature over an application-defined
    /// domain-separated message.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != SIGNATURE_LENGTH {
            return false;
        }
        ParsedPublicKey::new(&ML_DSA_87, self.as_bytes())
            .is_ok_and(|key| key.verify_sig(message, signature).is_ok())
    }
}

impl FromStr for PublicKey {
    type Err = Error;

    fn from_str(token: &str) -> Result<Self> {
        let encoded = token.strip_prefix(PUBLIC_KEY_PREFIX).ok_or_else(|| {
            Error::Invalid(format!("Public key must start with '{PUBLIC_KEY_PREFIX}'"))
        })?;
        let bytes = BASE64.decode(encoded).map_err(|error| {
            Error::Invalid(format!("Public key is not valid base64url: {error}"))
        })?;
        Self::from_bytes(&bytes)
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_token())
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicKey")
            .field(&self.fingerprint().to_string())
            .finish()
    }
}

const FINGERPRINT_LENGTH: usize = 48;

/// The SHA-384 of a raw ML-DSA-87 public key, written `SHA384:` and 64
/// unpadded base64url characters. SHA-384 is a CNSA 2.0 hash, and pinning a
/// fingerprint is as strong as pinning the key itself: its second-preimage
/// resistance holds against quantum attackers too, so a peer that presents
/// its full key can be checked against the 71-character fingerprint a person
/// entered. Like an OpenSSH `SHA256:` fingerprint it carries no checksum: a
/// mistyped one names no key, and the server it was meant to pin is refused.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; FINGERPRINT_LENGTH]);

impl Fingerprint {
    /// Whether `public_key` is the key this fingerprint names.
    pub fn matches(&self, public_key: &PublicKey) -> bool {
        public_key.fingerprint() == *self
    }
}

/// Parse a server fingerprint, `SHA384:` and the hash. A public key ID
/// naming the same key is refused: it is for a server to list.
impl FromStr for Fingerprint {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        if text.starts_with(PUBLIC_KEY_ID_PREFIX) {
            return Err(Error::Invalid(format!(
                "'{PUBLIC_KEY_ID_PREFIX}' starts a public key ID, which a server lists \
                 among its authorized clients; a server fingerprint starts with \
                 '{FINGERPRINT_PREFIX}'"
            )));
        }
        let encoded = text.strip_prefix(FINGERPRINT_PREFIX).ok_or_else(|| {
            Error::Invalid(format!(
                "Key fingerprint must start with '{FINGERPRINT_PREFIX}'"
            ))
        })?;
        let bytes = BASE64.decode(encoded).map_err(|error| {
            Error::Invalid(format!("Key fingerprint is not valid base64url: {error}"))
        })?;
        let hash = bytes.try_into().map_err(|bytes: Vec<u8>| {
            Error::Invalid(format!(
                "Key fingerprint must decode to {FINGERPRINT_LENGTH} bytes, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self(hash))
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{FINGERPRINT_PREFIX}{}", BASE64.encode(self.0))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Fingerprint")
            .field(&self.to_string())
            .finish()
    }
}

/// A public key's ID: the SHA-384 of the raw ML-DSA-87 public key, the hash
/// its [`Fingerprint`] holds, and a checksum, written `mldsa87-id:` and 70
/// unpadded base64url characters, the first 64 of which are the
/// fingerprint's. A client gives its key's ID to a server, which lists it
/// among its [`AuthorizedClients`]; a server fingerprint is refused in its
/// place, and so is an ID whose checksum does not match, which was mistyped.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKeyId(Fingerprint);

impl PublicKeyId {
    /// Whether `public_key` is the key this ID names.
    pub fn matches(&self, public_key: &PublicKey) -> bool {
        self.0.matches(public_key)
    }

    /// The same hash as a server fingerprint, which clients pin.
    pub fn fingerprint(&self) -> Fingerprint {
        self.0
    }
}

impl From<Fingerprint> for PublicKeyId {
    fn from(fingerprint: Fingerprint) -> Self {
        Self(fingerprint)
    }
}

/// Parse a public key ID, `mldsa87-id:` and the hash with its checksum. A
/// server fingerprint naming the same key is refused: it is for clients to
/// pin.
impl FromStr for PublicKeyId {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        if text.starts_with(FINGERPRINT_PREFIX) {
            return Err(Error::Invalid(format!(
                "'{FINGERPRINT_PREFIX}' starts a server fingerprint, which clients pin; a \
                 public key ID starts with '{PUBLIC_KEY_ID_PREFIX}'"
            )));
        }
        let hash = decode_checked(text, PUBLIC_KEY_ID_PREFIX, "Public key ID")?;
        Ok(Self(Fingerprint(*hash)))
    }
}

impl fmt::Display for PublicKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encode_checked(PUBLIC_KEY_ID_PREFIX, &self.0.0))
    }
}

impl fmt::Debug for PublicKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicKeyId")
            .field(&self.to_string())
            .finish()
    }
}

/// An ML-DSA-87 private signing key, kept as its FIPS 204 seed.
#[derive(Clone)]
pub struct PrivateKey {
    seed: Zeroizing<Seed>,
    key_pair: PqdsaKeyPair,
}

impl PrivateKey {
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0; SEED_LENGTH]);
        getrandom::fill(seed.as_mut()).map_err(|error| {
            Error::Invalid(format!(
                "Failed to generate an ML-DSA-87 private key: {error}"
            ))
        })?;
        Self::from_seed(&seed)
    }

    /// Expand a FIPS 204 key-generation seed. Every 32-byte seed is a valid
    /// key; this fails only if AWS-LC itself does.
    pub fn from_seed(seed: &Seed) -> Result<Self> {
        let key_pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed).map_err(|error| {
            Error::Invalid(format!("Failed to expand an ML-DSA-87 seed: {error}"))
        })?;
        Ok(Self {
            seed: Zeroizing::new(*seed),
            key_pair,
        })
    }

    pub fn seed(&self) -> &Seed {
        &self.seed
    }

    pub fn public_key(&self) -> PublicKey {
        let bytes: PublicKeyBytes = self
            .key_pair
            .public_key()
            .as_ref()
            .try_into()
            .expect("AWS-LC returns a public key of the ML-DSA-87 length");
        PublicKey(Box::new(bytes))
    }

    /// The private token: `mldsa87-sec:`, then the seed and its checksum.
    pub fn to_token(&self) -> String {
        encode_checked(PRIVATE_KEY_PREFIX, self.seed())
    }

    /// Whether `token` is a private token, and if not, whether it was
    /// mistyped or is no private token at all. Parsing a token
    /// ([`FromStr`]) refuses exactly what this refuses, with the same
    /// message; a token that passes fails to parse only if AWS-LC itself
    /// fails to expand its seed ([`from_seed`](Self::from_seed)). That lets
    /// a caller holding a stored key tell a key that is not one from a
    /// fault that says nothing about the key.
    pub fn check_token(token: &str) -> std::result::Result<(), TokenError> {
        decode_checked::<SEED_LENGTH>(token, PRIVATE_KEY_PREFIX, "Private key").map(|_| ())
    }

    /// Sign an application-defined domain-separated message. The signature
    /// is [`SIGNATURE_LENGTH`] bytes; signing is hedged (randomized), so two
    /// signatures of one message differ.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut signature = vec![0; SIGNATURE_LENGTH];
        self.key_pair
            .sign(message, &mut signature)
            .map_err(|error| Error::Invalid(format!("ML-DSA-87 signing failed: {error}")))?;
        Ok(signature)
    }

    /// Render a client's key file: the key's public key ID, which a server
    /// lists among its authorized clients, and its private token, each on a
    /// line of its own, with `#` lines explaining them. It holds no server
    /// fingerprint, which a client's key has no use for.
    pub fn to_client_key_file(&self, created: SystemTime) -> String {
        format!(
            "# ML-DSA-87 client authentication key\n\
             # Created: {}\n\
             #\n\
             # Public key ID: to authorize this client, add this line to a server's\n\
             # authorized-clients file, optionally followed by a space and a comment\n\
             # naming the client (such as \"alice laptop\").\n\
             {}\n\
             #\n\
             # Private key, keep secret:\n\
             {}\n",
            rfc3339_utc(created),
            self.public_key().id(),
            self.to_token()
        )
    }

    /// Render a server's key file: the key's server fingerprint, which the
    /// server's clients pin, and its private token, each on a line of its
    /// own, with `#` lines explaining them. It holds no public key ID, which
    /// a server's key has no use for.
    pub fn to_server_key_file(&self, created: SystemTime) -> String {
        format!(
            "# ML-DSA-87 server authentication key\n\
             # Created: {}\n\
             #\n\
             # Server fingerprint: this server's clients pin this line.\n\
             {}\n\
             #\n\
             # Private key, keep secret:\n\
             {}\n",
            rfc3339_utc(created),
            self.public_key().fingerprint(),
            self.to_token()
        )
    }
}

impl FromStr for PrivateKey {
    type Err = Error;

    fn from_str(token: &str) -> Result<Self> {
        let seed: Zeroizing<Seed> = decode_checked(token, PRIVATE_KEY_PREFIX, "Private key")?;
        Self::from_seed(&seed)
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey([REDACTED])")
    }
}

/// An entry of an authorized-clients file: a client's [`PublicKeyId`] plus
/// an optional comment that names the client for people.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedClient {
    id: PublicKeyId,
    comment: String,
}

impl AuthorizedClient {
    pub fn new(id: PublicKeyId, comment: &str) -> Result<Self> {
        let comment = validate_comment(comment)?;
        Ok(Self {
            id,
            comment: comment.to_string(),
        })
    }

    pub fn id(&self) -> PublicKeyId {
        self.id
    }

    pub fn comment(&self) -> &str {
        &self.comment
    }
}

/// The entry with no comment.
impl From<PublicKeyId> for AuthorizedClient {
    fn from(id: PublicKeyId) -> Self {
        Self {
            id,
            comment: String::new(),
        }
    }
}

impl fmt::Display for AuthorizedClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.id)?;
        if !self.comment.is_empty() {
            write!(f, " {}", self.comment)?;
        }
        Ok(())
    }
}

/// The clients an application accepts, indexed by [`PublicKeyId`]. A peer
/// presents its full public key; it is authorized when that key's ID has an
/// entry.
#[derive(Clone, Default)]
pub struct AuthorizedClients {
    clients: HashMap<PublicKeyId, String>,
}

impl AuthorizedClients {
    pub fn len(&self) -> usize {
        self.clients.len()
    }

    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }

    /// The comment of `public_key`'s entry, or `None` if it has none.
    pub fn comment(&self, public_key: &PublicKey) -> Option<&str> {
        self.clients.get(&public_key.id()).map(String::as_str)
    }

    pub fn contains(&self, public_key: &PublicKey) -> bool {
        self.clients.contains_key(&public_key.id())
    }

    pub fn iter(&self) -> impl Iterator<Item = AuthorizedClient> + '_ {
        self.clients.iter().map(|(id, comment)| AuthorizedClient {
            id: *id,
            comment: comment.clone(),
        })
    }
}

impl fmt::Debug for AuthorizedClients {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedClients")
            .field("client_count", &self.clients.len())
            .finish()
    }
}

/// Parse a bare private-key token or a complete key file. Besides `#` lines
/// and blank lines, a file holds exactly one `mldsa87-sec:` line and at most
/// one `mldsa87-id:` public key ID line and one `SHA384:` fingerprint
/// line, each of which must name that private key's public key and nothing
/// else.
pub fn parse_private_key(content: &str, origin: &str) -> Result<PrivateKey> {
    let invalid = |message: String| {
        Error::Invalid(format!(
            "Invalid authentication private key in {origin}: {message}"
        ))
    };
    let mut private_key_line = None;
    let mut public_key_id_line = None;
    let mut fingerprint_line = None;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Never echo an unrecognized line: it may be a mangled secret.
        let (slot, kind) = if line.starts_with(PRIVATE_KEY_PREFIX) {
            (&mut private_key_line, "private key")
        } else if line.starts_with(PUBLIC_KEY_ID_PREFIX) {
            (&mut public_key_id_line, "public key ID")
        } else if line.starts_with(FINGERPRINT_PREFIX) {
            (&mut fingerprint_line, "server fingerprint")
        } else {
            return Err(invalid(format!(
                "a line is none of a '{PRIVATE_KEY_PREFIX}' private key, a \
                 '{PUBLIC_KEY_ID_PREFIX}' public key ID or a \
                 '{FINGERPRINT_PREFIX}' fingerprint"
            )));
        };
        if slot.replace(line).is_some() {
            return Err(invalid(format!("multiple {kind} lines")));
        }
    }
    let private_key_line = private_key_line.ok_or_else(|| {
        Error::Invalid(format!("No authentication private key found in {origin}"))
    })?;
    let private_key =
        PrivateKey::from_str(private_key_line).map_err(|error| invalid(error.to_string()))?;
    let derived = private_key.public_key().fingerprint();
    // Each hash line must be bare and name the derived key.
    let check = |line: Option<&str>,
                 kind: &str,
                 parse: fn(&str) -> Result<Fingerprint>,
                 expected: String| {
        let Some(line) = line else { return Ok(()) };
        if line.contains(char::is_whitespace) {
            return Err(invalid(format!("the {kind} line must hold nothing else")));
        }
        let parsed = parse(line).map_err(|error| invalid(error.to_string()))?;
        if parsed != derived {
            return Err(invalid(format!(
                "{kind} line {line} does not match the private key, whose {kind} is \
                 {expected}"
            )));
        }
        Ok(())
    };
    check(
        public_key_id_line,
        "public key ID",
        |line| PublicKeyId::from_str(line).map(|id| id.fingerprint()),
        PublicKeyId::from(derived).to_string(),
    )?;
    check(
        fingerprint_line,
        "server fingerprint",
        Fingerprint::from_str,
        derived.to_string(),
    )?;
    Ok(private_key)
}

pub fn load_private_key(path: &Path) -> Result<PrivateKey> {
    let content = std::fs::read_to_string(path).map_err(|source| Error::ReadFile {
        kind: "private key",
        path: path.to_path_buf(),
        source,
    })?;
    parse_private_key(&content, &path.display().to_string())
}

/// Parse an authorized-clients document. Blank lines and lines whose first
/// non-whitespace character is `#` are ignored. The first whitespace-delimited
/// field is the client's `mldsa87-id:` public key ID; the rest is its
/// optional comment.
pub fn parse_authorized_clients(content: &str, origin: &str) -> Result<AuthorizedClients> {
    let mut clients = HashMap::new();
    for (index, line) in content.lines().enumerate() {
        let line_number = index + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let invalid = |error: Error| {
            Error::Invalid(format!(
                "Invalid authorized client at {origin}:{line_number}: {error}"
            ))
        };
        let id_end = line.find(char::is_whitespace).unwrap_or(line.len());
        let (id, comment) = line.split_at(id_end);
        let id = PublicKeyId::from_str(id).map_err(invalid)?;
        let client = AuthorizedClient::new(id, comment).map_err(invalid)?;
        clients.insert(client.id, client.comment);
    }
    Ok(AuthorizedClients { clients })
}

pub fn parse_authorized_client_entries(
    entries: &[String],
    origin: &str,
) -> Result<AuthorizedClients> {
    parse_authorized_clients(&entries.join("\n"), origin)
}

pub fn load_authorized_clients(path: &Path) -> Result<AuthorizedClients> {
    let content = std::fs::read_to_string(path).map_err(|source| Error::ReadFile {
        kind: "authorized clients",
        path: path.to_path_buf(),
        source,
    })?;
    parse_authorized_clients(&content, &path.display().to_string())
}

fn validate_comment(comment: &str) -> Result<&str> {
    let comment = comment.trim();
    if comment.contains(['\n', '\r']) {
        return Err(Error::Invalid(
            "Authorized-client comment must not contain line breaks".to_string(),
        ));
    }
    Ok(comment)
}

/// Write a private key file without overwriting by default. On Unix the file
/// is created and retained with mode `0600`, including forced overwrites,
/// which replace the target atomically via a temporary file.
pub fn write_private_key_file(path: &Path, content: &str, force: bool) -> Result<()> {
    let write_error = |source| Error::WriteFile {
        path: path.to_path_buf(),
        source,
    };

    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(write_error)?;
    }

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    if !force {
        let mut file = options.open(path).map_err(|source| {
            if source.kind() == std::io::ErrorKind::AlreadyExists {
                Error::FileExists(path.to_path_buf())
            } else {
                write_error(source)
            }
        })?;
        return write_and_sync(&mut file, content).map_err(write_error);
    }

    let mut suffix = [0; 8];
    getrandom::fill(&mut suffix)
        .map_err(|error| write_error(std::io::Error::other(error.to_string())))?;
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(path.file_name().unwrap_or_default());
    temp_name.push(format!(".{}.tmp", BASE64.encode(suffix)));
    let temp_path = path.with_file_name(temp_name);

    let result = options
        .open(&temp_path)
        .and_then(|mut file| write_and_sync(&mut file, content))
        .and_then(|()| std::fs::rename(&temp_path, path))
        .map_err(write_error);
    if result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    result
}

fn write_and_sync(file: &mut std::fs::File, content: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(content.as_bytes())?;
    file.sync_all()
}

/// The role a command acts for, which decides the one name of a key it
/// gives: a client's key is named by its public key ID, a server's by its
/// server fingerprint.
#[cfg(feature = "commands")]
#[derive(Clone, Copy)]
enum Role {
    Client,
    Server,
}

#[cfg(feature = "commands")]
impl Role {
    /// The JSON field that holds `public_key`'s name in this role, and the
    /// name.
    fn name(self, public_key: &PublicKey) -> (&'static str, String) {
        match self {
            Role::Client => ("public_key_id", public_key.id().to_string()),
            Role::Server => ("fingerprint", public_key.fingerprint().to_string()),
        }
    }
}

#[cfg(feature = "commands")]
fn generate_key_command(role: Role, output: Option<&Path>, force: bool, json: bool) -> Result<()> {
    let private_key = PrivateKey::generate()?;
    if json {
        let (field, name) = role.name(&private_key.public_key());
        println!(
            "{}",
            serde_json::json!({ field: name, "private_key": private_key.to_token() })
        );
        return Ok(());
    }
    let created = SystemTime::now();
    let key_file = match role {
        Role::Client => private_key.to_client_key_file(created),
        Role::Server => private_key.to_server_key_file(created),
    };
    if let Some(path) = output.filter(|path| path.as_os_str() != "-") {
        write_private_key_file(path, &key_file, force)?;
    } else {
        print!("{key_file}");
    }
    Ok(())
}

#[cfg(feature = "commands")]
fn show_key_command(role: Role, path: &Path, json: bool) -> Result<()> {
    let (field, name) = role.name(&load_private_key(path)?.public_key());
    if json {
        println!("{}", serde_json::json!({ field: name }));
    } else {
        println!("{name}");
    }
    Ok(())
}

/// Shared implementation for application and standalone
/// `generate-client-key` commands: generate a key and write its client key
/// file ([`PrivateKey::to_client_key_file`]) to `output`, or to stdout when
/// there is none or it is `-`. With `json`, print the key's public key ID
/// and private token as one JSON object instead.
#[cfg(feature = "commands")]
pub fn generate_client_key_command(output: Option<&Path>, force: bool, json: bool) -> Result<()> {
    generate_key_command(Role::Client, output, force, json)
}

/// Shared implementation for application and standalone
/// `generate-server-key` commands: generate a key and write its server key
/// file ([`PrivateKey::to_server_key_file`]) to `output`, or to stdout when
/// there is none or it is `-`. With `json`, print the key's server
/// fingerprint and private token as one JSON object instead.
#[cfg(feature = "commands")]
pub fn generate_server_key_command(output: Option<&Path>, force: bool, json: bool) -> Result<()> {
    generate_key_command(Role::Server, output, force, json)
}

/// Shared implementation for application and standalone `show-client-key`
/// commands: print a private key file's public key ID, which a server lists
/// among its authorized clients.
#[cfg(feature = "commands")]
pub fn show_client_key_command(path: &Path, json: bool) -> Result<()> {
    show_key_command(Role::Client, path, json)
}

/// Shared implementation for application and standalone `show-server-key`
/// commands: print a private key file's server fingerprint, which the
/// server's clients pin.
#[cfg(feature = "commands")]
pub fn show_server_key_command(path: &Path, json: bool) -> Result<()> {
    show_key_command(Role::Server, path, json)
}

/// Format a timestamp as an RFC 3339 UTC instant without pulling a time crate
/// into every consumer.
pub fn rfc3339_utc(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map(|since_epoch| since_epoch.as_secs())
        .unwrap_or(0);
    let (year, month, day) = civil_from_days((seconds / 86_400) as i64);
    let seconds_of_day = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds_of_day / 3600,
        (seconds_of_day % 3600) / 60,
        seconds_of_day % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = (shifted - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_index + 2) / 5 + 1) as u32;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    } as u32;
    let year = year_of_era as i64 + era * 400;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> PrivateKey {
        PrivateKey::from_seed(&[byte; SEED_LENGTH]).unwrap()
    }

    #[test]
    fn private_and_public_tokens_round_trip() {
        let private_key = key(42);
        let private_token = private_key.to_token();
        let public_token = private_key.public_key().to_token();

        assert_eq!(private_token.len(), PRIVATE_KEY_PREFIX.len() + 48);
        assert_eq!(public_token.len(), PUBLIC_KEY_PREFIX.len() + 3456);
        assert_eq!(
            PrivateKey::from_str(&private_token).unwrap().to_token(),
            private_token
        );
        assert_eq!(
            PublicKey::from_str(&public_token).unwrap().to_token(),
            public_token
        );
    }

    /// The seed expands to the key the other FIPS 204 implementations derive
    /// (Python `cryptography` and Node.js, which the key scripts use), and the
    /// checksums are the ones the key scripts compute.
    #[test]
    fn tokens_match_other_implementations() {
        let private_key = key(42);
        let public_key = private_key.public_key();
        assert_eq!(
            public_key.fingerprint().to_string(),
            "SHA384:_5PxdZN4c1bbILDQ2xYqCdlR7RkSmyHgsGwAsW-IQyc8HwliX01KUeAhxbp1EUT3"
        );
        assert_eq!(
            public_key.id().to_string(),
            "mldsa87-id:_5PxdZN4c1bbILDQ2xYqCdlR7RkSmyHgsGwAsW-IQyc8HwliX01KUeAhxbp1EUT30LN67w"
        );
        assert_eq!(
            private_key.to_token(),
            "mldsa87-sec:KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKiqrfsyD"
        );
    }

    /// Every way of mistyping one character of `token`, or of swapping two
    /// neighbors, that leaves it a different text.
    fn typos(token: &str, prefix: &str) -> Vec<String> {
        const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let encoded: Vec<char> = token.strip_prefix(prefix).unwrap().chars().collect();
        let rebuild = |chars: &[char]| format!("{prefix}{}", chars.iter().collect::<String>());
        let mut typos = Vec::new();
        for index in 0..encoded.len() {
            for replacement in ALPHABET.chars().filter(|&other| other != encoded[index]) {
                let mut mistyped = encoded.clone();
                mistyped[index] = replacement;
                typos.push(rebuild(&mistyped));
            }
            if index + 1 < encoded.len() && encoded[index] != encoded[index + 1] {
                let mut swapped = encoded.clone();
                swapped.swap(index, index + 1);
                typos.push(rebuild(&swapped));
            }
        }
        typos
    }

    /// A private token or a public key ID with one character mistyped, or two
    /// swapped, is refused, and the error never echoes a private token.
    #[test]
    fn checksums_refuse_mistyped_tokens() {
        let private_key = key(42);
        let token = private_key.to_token();
        let id = private_key.public_key().id().to_string();

        let mistyped_tokens = typos(&token, PRIVATE_KEY_PREFIX);
        assert!(mistyped_tokens.len() > 48 * 63);
        for mistyped in mistyped_tokens {
            let error = PrivateKey::from_str(&mistyped).unwrap_err().to_string();
            assert!(!error.contains(&mistyped[PRIVATE_KEY_PREFIX.len()..]));
        }
        let mistyped_ids = typos(&id, PUBLIC_KEY_ID_PREFIX);
        assert!(mistyped_ids.len() > 70 * 63);
        for mistyped in mistyped_ids {
            assert!(mistyped.parse::<PublicKeyId>().is_err(), "{mistyped}");
        }

        let encoded = &token[PRIVATE_KEY_PREFIX.len()..];
        let mistyped = format!(
            "{PRIVATE_KEY_PREFIX}{}{encoded}",
            if encoded.starts_with('A') { 'B' } else { 'A' }
        );
        let mistyped = &mistyped[..token.len()];
        let error = PrivateKey::from_str(mistyped).unwrap_err().to_string();
        assert!(error.contains("checksum does not match"), "{error}");
        let error = parse_private_key(mistyped, "fixture")
            .unwrap_err()
            .to_string();
        assert!(error.contains("fixture"), "{error}");
        assert!(error.contains("checksum does not match"), "{error}");

        // With a character dropped, or one that is not base64url, the error
        // names no character of the token.
        let dropped = &token[..token.len() - 1];
        for mangled in [dropped.to_string(), format!("{dropped}!")] {
            let error = PrivateKey::from_str(&mangled).unwrap_err().to_string();
            assert!(
                error == "Private key is not valid base64url"
                    || error
                        == "Private key must decode to 36 bytes (32 bytes and a 4-byte \
                            checksum), got 35",
                "{error}"
            );
        }

        let mut mistyped = id.clone();
        let last = if id.ends_with('A') { 'Q' } else { 'A' };
        mistyped.replace_range(id.len() - 1.., &last.to_string());
        let error = parse_authorized_clients(&format!("{mistyped} alice"), "fixture")
            .unwrap_err()
            .to_string();
        assert!(error.contains("fixture:1"), "{error}");
        assert!(error.contains("checksum does not match"), "{error}");
    }

    /// [`PrivateKey::check_token`] says which refusal a token gets, and
    /// parsing refuses the same tokens with the same words.
    #[test]
    fn check_token_tells_a_mistyped_token_from_what_is_not_one() {
        let private_key = key(42);
        let token = private_key.to_token();
        let encoded = &token[PRIVATE_KEY_PREFIX.len()..];
        assert_eq!(PrivateKey::check_token(&token), Ok(()));

        let refusal = |text: &str| {
            let refused = PrivateKey::check_token(text).unwrap_err();
            let parsed = PrivateKey::from_str(text).unwrap_err().to_string();
            assert_eq!(refused.to_string(), parsed);
            assert!(!parsed.contains(encoded), "{parsed}");
            refused.kind()
        };

        // One wrong character anywhere, in the seed or in the checksum.
        for mistyped in typos(&token, PRIVATE_KEY_PREFIX) {
            assert_eq!(refusal(&mistyped), TokenErrorKind::Mistyped);
        }
        // The seed's checksum under another prefix is not the token's.
        let mut bytes = private_key.seed().to_vec();
        bytes.extend_from_slice(&checksum(PUBLIC_KEY_ID_PREFIX, private_key.seed()));
        let other = format!("{PRIVATE_KEY_PREFIX}{}", BASE64.encode(bytes));
        assert_eq!(refusal(&other), TokenErrorKind::Mistyped);

        let id = private_key.public_key().id().to_string();
        let bare_seed = format!("{PRIVATE_KEY_PREFIX}{}", BASE64.encode(private_key.seed()));
        for not_a_token in [
            "",
            "nope",
            PRIVATE_KEY_PREFIX,
            encoded,
            // Another prefix, a public key ID, and the token not trimmed.
            &format!("ed25519-sec:{encoded}"),
            &id,
            &format!(" {token}"),
            // No checksum, a character short, one too many, not base64url.
            &bare_seed,
            &token[..token.len() - 1],
            &format!("{token}AAAA"),
            &format!("{PRIVATE_KEY_PREFIX}{}", "!".repeat(48)),
        ] {
            assert_eq!(
                refusal(not_a_token),
                TokenErrorKind::Malformed,
                "{not_a_token}"
            );
        }
    }

    /// A checksum is bound to its token's prefix, and a hash or a seed with
    /// no checksum is not a token: neither the fingerprint's hash under the
    /// public key ID's prefix, nor a bare seed.
    #[test]
    fn rejects_tokens_without_their_own_checksum() {
        let private_key = key(42);
        let fingerprint = private_key.public_key().fingerprint().to_string();
        let hash = fingerprint.strip_prefix(FINGERPRINT_PREFIX).unwrap();
        let error = format!("{PUBLIC_KEY_ID_PREFIX}{hash}")
            .parse::<PublicKeyId>()
            .unwrap_err()
            .to_string();
        assert!(error.contains("must decode to 52 bytes"), "{error}");
        assert!(error.contains("got 48"), "{error}");

        let bare_seed = format!("{PRIVATE_KEY_PREFIX}{}", BASE64.encode(private_key.seed()));
        let error = PrivateKey::from_str(&bare_seed).unwrap_err().to_string();
        assert!(error.contains("must decode to 36 bytes"), "{error}");
        assert!(error.contains("got 32"), "{error}");

        // The seed's checksum under another prefix is not the token's.
        let mut bytes = private_key.seed().to_vec();
        bytes.extend_from_slice(&checksum(PUBLIC_KEY_ID_PREFIX, private_key.seed()));
        let other = format!("{PRIVATE_KEY_PREFIX}{}", BASE64.encode(bytes));
        let error = PrivateKey::from_str(&other).unwrap_err().to_string();
        assert!(error.contains("checksum does not match"), "{error}");
    }

    #[test]
    fn fingerprints_round_trip_and_match_only_their_key() {
        let public_key = key(42).public_key();
        let fingerprint = public_key.fingerprint();
        let parsed: Fingerprint = fingerprint.to_string().parse().unwrap();

        assert_eq!(parsed, fingerprint);
        assert!(parsed.matches(&public_key));
        assert!(!parsed.matches(&key(43).public_key()));
    }

    #[test]
    fn rejects_malformed_fingerprints() {
        let valid = key(42).public_key().fingerprint().to_string();
        let encoded = valid.strip_prefix(FINGERPRINT_PREFIX).unwrap();

        assert!(encoded.parse::<Fingerprint>().is_err());
        assert!(format!("SHA512:{encoded}").parse::<Fingerprint>().is_err());
        // A SHA-256 fingerprint is not a fingerprint, whatever its prefix.
        let sha256 = BASE64.encode([0u8; 32]);
        assert!(format!("SHA256:{sha256}").parse::<Fingerprint>().is_err());
        assert!(
            format!("{FINGERPRINT_PREFIX}{sha256}")
                .parse::<Fingerprint>()
                .is_err()
        );
        assert!(
            format!("{FINGERPRINT_PREFIX}!!!")
                .parse::<Fingerprint>()
                .is_err()
        );
        assert!(
            format!("{FINGERPRINT_PREFIX}{}", &encoded[..63])
                .parse::<Fingerprint>()
                .is_err()
        );
        assert!(
            key(42)
                .public_key()
                .to_token()
                .parse::<Fingerprint>()
                .is_err()
        );
    }

    #[test]
    fn signatures_are_app_defined() {
        let private_key = key(42);
        let public_key = private_key.public_key();
        let signature = private_key.sign(b"app-domain\0message").unwrap();

        assert_eq!(signature.len(), SIGNATURE_LENGTH);
        assert!(public_key.verify(b"app-domain\0message", &signature));
        assert!(!public_key.verify(b"other-domain\0message", &signature));
        assert!(!public_key.verify(b"app-domain\0message", &signature[..SIGNATURE_LENGTH - 1]));
        assert!(
            !key(43)
                .public_key()
                .verify(b"app-domain\0message", &signature)
        );

        let mut tampered = signature.clone();
        tampered[0] ^= 1;
        assert!(!public_key.verify(b"app-domain\0message", &tampered));
    }

    /// The public key ID and the server fingerprint carry the same hash, but
    /// each prefix is refused where the other belongs.
    #[test]
    fn public_key_id_and_fingerprint_prefixes_are_not_interchangeable() {
        let public_key = key(42).public_key();
        let fingerprint = public_key.fingerprint();
        let id = public_key.id();
        let entry = id.to_string();
        let encoded = fingerprint
            .to_string()
            .strip_prefix(FINGERPRINT_PREFIX)
            .unwrap()
            .to_string();

        // The ID is the fingerprint's hash followed by the ID's checksum.
        assert!(entry.starts_with(&format!("{PUBLIC_KEY_ID_PREFIX}{encoded}")));
        assert_eq!(entry.len(), PUBLIC_KEY_ID_PREFIX.len() + 70);
        assert_eq!(entry.parse::<PublicKeyId>().unwrap(), id);
        assert_eq!(id, PublicKeyId::from(fingerprint));
        assert_eq!(id.fingerprint(), fingerprint);
        assert!(id.matches(&public_key));
        assert!(!id.matches(&key(43).public_key()));
        assert_eq!(format!("{id:?}"), format!("PublicKeyId({entry:?})"));

        let error = entry.parse::<Fingerprint>().unwrap_err().to_string();
        assert!(error.contains("public key ID"), "{error}");
        let error = parse_authorized_clients(&fingerprint.to_string(), "fixture")
            .unwrap_err()
            .to_string();
        assert!(error.contains("fixture:1"), "{error}");
        assert!(error.contains("server fingerprint"), "{error}");
    }

    #[test]
    fn client_key_file_round_trips_and_its_id_line_is_an_entry() {
        let private_key = key(42);
        let entry = private_key.public_key().id();
        let file = private_key.to_client_key_file(UNIX_EPOCH);

        assert_eq!(
            file,
            format!(
                "# ML-DSA-87 client authentication key\n\
                 # Created: 1970-01-01T00:00:00Z\n\
                 #\n\
                 # Public key ID: to authorize this client, add this line to a server's\n\
                 # authorized-clients file, optionally followed by a space and a comment\n\
                 # naming the client (such as \"alice laptop\").\n\
                 {entry}\n\
                 #\n\
                 # Private key, keep secret:\n\
                 {}\n",
                private_key.to_token()
            )
        );
        assert!(!file.contains(FINGERPRINT_PREFIX));
        assert_eq!(
            parse_private_key(&file, "fixture").unwrap().to_token(),
            private_key.to_token()
        );

        let line = file
            .lines()
            .find(|line| line.starts_with(PUBLIC_KEY_ID_PREFIX))
            .unwrap();
        let authorized =
            parse_authorized_clients(&format!("{line} alice laptop"), "fixture").unwrap();
        assert_eq!(
            authorized.comment(&private_key.public_key()),
            Some("alice laptop")
        );
    }

    #[test]
    fn server_key_file_round_trips_and_its_fingerprint_line_is_a_pin() {
        let private_key = key(42);
        let fingerprint = private_key.public_key().fingerprint();
        let file = private_key.to_server_key_file(UNIX_EPOCH);

        assert_eq!(
            file,
            format!(
                "# ML-DSA-87 server authentication key\n\
                 # Created: 1970-01-01T00:00:00Z\n\
                 #\n\
                 # Server fingerprint: this server's clients pin this line.\n\
                 {fingerprint}\n\
                 #\n\
                 # Private key, keep secret:\n\
                 {}\n",
                private_key.to_token()
            )
        );
        assert!(!file.contains(PUBLIC_KEY_ID_PREFIX));
        assert_eq!(
            parse_private_key(&file, "fixture").unwrap().to_token(),
            private_key.to_token()
        );

        let pin = file
            .lines()
            .find(|line| line.starts_with(FINGERPRINT_PREFIX))
            .unwrap();
        assert!(
            pin.parse::<Fingerprint>()
                .unwrap()
                .matches(&private_key.public_key())
        );
    }

    /// The file 0.2.0 and 0.2.1 generated, holding both of the key's names,
    /// which every 0.2 release reads.
    #[test]
    fn key_file_with_both_names_still_parses() {
        let private_key = key(42);
        let fingerprint = private_key.public_key().fingerprint();
        let entry = private_key.public_key().id();
        let file = format!(
            "# ML-DSA-87 authentication key\n\
             # Created: 1970-01-01T00:00:00Z\n\
             #\n\
             # Public key ID: to authorize this key, add this line to a server's\n\
             # authorized-clients file, optionally followed by a space and a comment\n\
             # naming the client (such as \"alice laptop\").\n\
             {entry}\n\
             #\n\
             # Server fingerprint: if this is a server's key, its clients pin this line.\n\
             {fingerprint}\n\
             #\n\
             # Private key, keep secret:\n\
             {}\n",
            private_key.to_token()
        );
        assert_eq!(
            parse_private_key(&file, "fixture").unwrap().to_token(),
            private_key.to_token()
        );
    }

    #[test]
    fn key_file_lines_may_come_in_any_order() {
        let private_key = key(42);
        let fingerprint = private_key.public_key().fingerprint();
        let content = format!(
            "{fingerprint}\n{}\n{}\n",
            private_key.to_token(),
            PublicKeyId::from(fingerprint)
        );
        assert_eq!(
            parse_private_key(&content, "fixture").unwrap().to_token(),
            private_key.to_token()
        );
    }

    #[test]
    fn key_file_rejects_stale_annotated_or_repeated_lines() {
        let private_key = key(42);
        let token = private_key.to_token();
        let fingerprint = private_key.public_key().fingerprint();
        let entry = PublicKeyId::from(fingerprint);
        let other = key(43).public_key().fingerprint();

        for (stale, expected) in [
            (PublicKeyId::from(other).to_string(), entry.to_string()),
            (other.to_string(), fingerprint.to_string()),
        ] {
            let error = parse_private_key(&format!("{stale}\n{token}\n"), "fixture")
                .unwrap_err()
                .to_string();
            assert!(error.contains("does not match"), "{error}");
            assert!(error.contains(&expected), "{error}");
        }
        for line in [entry.to_string(), fingerprint.to_string()] {
            let annotated = format!("{line} alice laptop\n{token}\n");
            assert!(parse_private_key(&annotated, "fixture").is_err());
            let twice = format!("{line}\n{line}\n{token}\n");
            assert!(parse_private_key(&twice, "fixture").is_err());
        }
    }

    /// An unrecognized line is refused without echoing it: it may be a
    /// mangled secret, such as a token with its prefix cut off.
    #[test]
    fn key_file_rejects_other_lines_without_echoing_them() {
        let private_key = key(42);
        let token = private_key.to_token();
        let encoded = token.strip_prefix(PRIVATE_KEY_PREFIX).unwrap();
        for content in [
            format!("{encoded}\n{token}\n"),
            format!("# Public key: x\n{}\n{token}\n", private_key.public_key()),
        ] {
            let error = parse_private_key(&content, "fixture")
                .unwrap_err()
                .to_string();
            assert!(error.contains("none of"), "{error}");
            assert!(!error.contains(encoded), "{error}");
        }
    }

    #[test]
    fn authorized_clients_accept_whitespace_and_comments() {
        let a = key(1);
        let b = key(2);
        let content = format!(
            "  # clients\n\n{}\n\t{}   bob workstation  \n",
            a.public_key().id(),
            b.public_key().id()
        );
        let authorized = parse_authorized_clients(&content, "fixture").unwrap();

        assert_eq!(authorized.len(), 2);
        assert_eq!(authorized.comment(&a.public_key()), Some(""));
        assert_eq!(authorized.comment(&b.public_key()), Some("bob workstation"));
        assert!(authorized.contains(&a.public_key()));
        assert!(!authorized.contains(&key(3).public_key()));
    }

    #[test]
    fn authorized_clients_keep_the_last_entry_for_a_key() {
        let entry = key(1).public_key().id();
        let content = format!("{entry} old\n{entry} new\n");
        let authorized = parse_authorized_clients(&content, "fixture").unwrap();

        assert_eq!(authorized.len(), 1);
        assert_eq!(authorized.comment(&key(1).public_key()), Some("new"));
    }

    /// An entry names a key by its ID; a full public token is not one.
    #[test]
    fn authorized_clients_reject_public_tokens() {
        let error = parse_authorized_clients(&key(1).public_key().to_token(), "fixture")
            .unwrap_err()
            .to_string();
        assert!(error.contains("fixture:1"), "{error}");
        assert!(error.contains(PUBLIC_KEY_ID_PREFIX), "{error}");
    }

    #[test]
    fn rejects_invalid_material_and_multiline_comments() {
        assert!(PrivateKey::from_str("mldsa87-sec:!!!").is_err());
        assert!(PrivateKey::from_str("mldsa87-sec:AA").is_err());
        assert!(PublicKey::from_str("mldsa87-pub:AA").is_err());
        // Another algorithm's tokens are not keys of this format.
        assert!(PrivateKey::from_str(&format!("ed25519-sec:{}", BASE64.encode([0; 32]))).is_err());
        assert!(
            PublicKey::from_str(&key(1).public_key().to_token().replacen(
                PUBLIC_KEY_PREFIX,
                "ed25519-pub:",
                1
            ))
            .is_err()
        );
        assert!(AuthorizedClient::new(key(1).public_key().id(), "alice\nbob").is_err());
        assert!(parse_private_key("mldsa87-sec:AA\nmldsa87-sec:AA", "fixture").is_err());
        assert!(parse_private_key("# only comments\n", "fixture").is_err());
    }

    #[test]
    fn debug_shows_neither_the_secret_nor_the_full_public_key() {
        let private_key = key(42);
        let public_key = private_key.public_key();
        assert_eq!(format!("{private_key:?}"), "PrivateKey([REDACTED])");
        assert_eq!(
            format!("{public_key:?}"),
            format!("PublicKey({:?})", public_key.fingerprint().to_string())
        );
    }

    #[test]
    fn writes_without_overwriting() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested/client.key");
        write_private_key_file(&path, "first", false).unwrap();
        assert!(matches!(
            write_private_key_file(&path, "second", false),
            Err(Error::FileExists(_))
        ));
        write_private_key_file(&path, "second", true).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[cfg(feature = "commands")]
    #[test]
    fn role_commands_write_a_key_file_naming_the_key_for_that_role_only() {
        let directory = tempfile::tempdir().unwrap();

        let client = directory.path().join("client.key");
        generate_client_key_command(Some(&client), false, false).unwrap();
        let content = std::fs::read_to_string(&client).unwrap();
        let public_key = parse_private_key(&content, "fixture").unwrap().public_key();
        let id = public_key.id().to_string();
        assert!(content.lines().any(|line| line == id));
        assert!(!content.contains(FINGERPRINT_PREFIX));

        let server = directory.path().join("server.key");
        generate_server_key_command(Some(&server), false, false).unwrap();
        let content = std::fs::read_to_string(&server).unwrap();
        let public_key = parse_private_key(&content, "fixture").unwrap().public_key();
        let fingerprint = public_key.fingerprint().to_string();
        assert!(content.lines().any(|line| line == fingerprint));
        assert!(!content.contains(PUBLIC_KEY_ID_PREFIX));

        // A key has no role of its own: either file shows either name.
        for path in [&client, &server] {
            for json in [false, true] {
                show_client_key_command(path, json).unwrap();
                show_server_key_command(path, json).unwrap();
            }
        }
    }

    #[test]
    fn formats_the_unix_epoch() {
        assert_eq!(rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00Z");
    }
}
