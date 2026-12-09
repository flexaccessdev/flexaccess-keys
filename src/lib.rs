//! Shared ML-DSA-87 authentication keys for FlexAccess applications.
//!
//! This crate owns the app-independent `mldsa87-sec:` / `mldsa87-pub:` key
//! format, `mldsa87-id:` public key IDs and `SHA384:` fingerprints, key-file
//! and authorized-clients parsing, and raw signing and verification.
//! Applications remain responsible for their own domain-separated
//! authentication transcripts and wire protocols.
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
use std::path::{Path, PathBuf};
use std::str::FromStr;

use aws_lc_rs::digest::{Context, SHA384, digest};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, ParsedPublicKey, PqdsaKeyPair};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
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

/// Why the library refused an input, or failed.
///
/// Every failure a caller may need to tell from another is a variant here or
/// a kind inside one, so that telling two apart never takes a new release of
/// this crate: a token that was refused ([`Error::Token`], whose
/// [`TokenError::kind`] says how), a key file ([`Error::KeyFile`], whose
/// [`KeyFileError::kind`] says how), an entry of an authorized-clients
/// document ([`Error::AuthorizedClient`]), a file that could not be read
/// ([`Error::ReadFile`]), and a fault of the system or of AWS-LC that says
/// nothing about the key ([`Error::Fault`]).
///
/// `Display` gives the whole message, the cause included. The parts are in
/// the variants and not behind [`source`](std::error::Error::source), which
/// is always `None`, so a caller that prints an error's chain prints nothing
/// twice. No message echoes a private token or any character of one.
///
/// This enum and the others that say why something was refused are
/// `#[non_exhaustive]`: a later release may add to them, and a `match` on
/// one needs a `_` arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A token was refused: a private key, a public key, a public key ID or
    /// a server fingerprint.
    Token(TokenError),

    /// A private key given as a bare token or as a key file was refused.
    KeyFile(KeyFileError),

    /// The entry on line `line`, counted from 1, of the authorized-clients
    /// document `origin` was refused. `error` is why: an [`Error::Token`]
    /// for its public key ID, or [`Error::CommentLineBreak`].
    #[non_exhaustive]
    AuthorizedClient {
        origin: String,
        line: usize,
        error: Box<Error>,
    },

    /// An authorized client's comment holds a line break.
    CommentLineBreak,

    /// The file at `path` could not be read; `error` is why.
    #[non_exhaustive]
    ReadFile {
        kind: FileKind,
        path: PathBuf,
        error: std::io::Error,
    },

    /// The system's random number generator or AWS-LC failed in `operation`,
    /// with `message` its own account of why. It says nothing about the key.
    #[non_exhaustive]
    Fault {
        operation: Operation,
        message: String,
    },
}

/// `Result` with this crate's [`Error`], unless another error is named.
pub type Result<T, E = Error> = std::result::Result<T, E>;

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(error) => error.fmt(formatter),
            Self::KeyFile(error) => error.fmt(formatter),
            Self::AuthorizedClient {
                origin,
                line,
                error,
            } => write!(
                formatter,
                "Invalid authorized client at {origin}:{line}: {error}"
            ),
            Self::CommentLineBreak => {
                formatter.write_str("Authorized-client comment must not contain line breaks")
            }
            Self::ReadFile { kind, path, error } => {
                write!(
                    formatter,
                    "Failed to read {kind} file {}: {error}",
                    path.display()
                )
            }
            Self::Fault { operation, message } => match operation {
                Operation::GenerateSeed => write!(
                    formatter,
                    "Failed to generate an ML-DSA-87 private key: {message}"
                ),
                Operation::ExpandSeed => {
                    write!(formatter, "Failed to expand an ML-DSA-87 seed: {message}")
                }
                Operation::Sign => write!(formatter, "ML-DSA-87 signing failed: {message}"),
            },
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    /// The token that was refused, wherever it was read: on its own
    /// ([`Error::Token`]), on a line of a key file ([`Error::KeyFile`]) or in
    /// an authorized-clients entry ([`Error::AuthorizedClient`]). `None` for
    /// an error that refused no token.
    ///
    /// A caller that tells a mistyped key from text that is no key asks this,
    /// and gets the same answer whichever function read the key:
    ///
    /// ```
    /// use flexaccess_keys::{TokenErrorKind, parse_private_key};
    ///
    /// let error = parse_private_key("mldsa87-sec:AAAA", "example").unwrap_err();
    /// let kind = error.token_error().map(|refused| refused.kind());
    /// assert_eq!(kind, Some(TokenErrorKind::Length));
    /// ```
    pub fn token_error(&self) -> Option<&TokenError> {
        match self {
            Self::Token(error) => Some(error),
            Self::KeyFile(error) => error.cause()?.token_error(),
            Self::AuthorizedClient { error, .. } => error.token_error(),
            Self::CommentLineBreak | Self::ReadFile { .. } | Self::Fault { .. } => None,
        }
    }
}

/// The file an [`Error::ReadFile`] could not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FileKind {
    PrivateKey,
    AuthorizedClients,
}

impl fmt::Display for FileKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::PrivateKey => "private key",
            Self::AuthorizedClients => "authorized clients",
        })
    }
}

/// What an [`Error::Fault`] failed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Operation {
    /// Drawing a new key's seed from the system's random number generator.
    GenerateSeed,
    /// Expanding a seed into its key pair, in AWS-LC.
    ExpandSeed,
    /// Signing, in AWS-LC.
    Sign,
}

/// The tokens of the key format: what a [`TokenError`] refused, and the
/// lines of a key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Token {
    /// `mldsa87-sec:`
    PrivateKey,
    /// `mldsa87-pub:`, or the public key's raw bytes.
    PublicKey,
    /// `mldsa87-id:`
    PublicKeyId,
    /// `SHA384:`
    Fingerprint,
}

impl Token {
    /// The token's name at the start of a message.
    fn title(self) -> &'static str {
        match self {
            Self::PrivateKey => "Private key",
            Self::PublicKey => "Public key",
            Self::PublicKeyId => "Public key ID",
            Self::Fingerprint => "Key fingerprint",
        }
    }
}

impl fmt::Display for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::PrivateKey => "private key",
            Self::PublicKey => "public key",
            Self::PublicKeyId => "public key ID",
            Self::Fingerprint => "server fingerprint",
        })
    }
}

/// Why a token was not read: [`token`](Self::token) says which was being
/// read, and [`kind`](Self::kind) how it was refused, which tells one that
/// was mistyped from text that is no such token at all. Its message never
/// echoes a private token or any character of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenError {
    token: Token,
    kind: TokenErrorKind,
    message: String,
}

/// The ways a token is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TokenErrorKind {
    /// The key's other name: a public key ID where a server fingerprint is
    /// read, or a server fingerprint where a public key ID is read.
    OtherToken,
    /// It does not start with the token's prefix.
    Prefix,
    /// What follows the prefix is not unpadded base64url. A token cut short
    /// is this or [`Length`](Self::Length), as its last character falls.
    Encoding,
    /// It decodes to another length than the token's.
    Length,
    /// A private token or a public key ID of the right length, in base64url
    /// characters, that is not one its checksum allows: it was mistyped.
    Mistyped,
    /// Bytes of a public key's length that are no ML-DSA-87 public key.
    InvalidKey,
}

impl TokenError {
    /// The token that was being read.
    pub fn token(&self) -> Token {
        self.token
    }

    pub fn kind(&self) -> TokenErrorKind {
        self.kind
    }

    fn new(token: Token, kind: TokenErrorKind, message: String) -> Self {
        Self {
            token,
            kind,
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
        Self::Token(error)
    }
}

/// Why a private key given as a bare token or as a key file was refused:
/// [`kind`](Self::kind) says how, [`line`](Self::line) which of its lines,
/// and [`cause`](Self::cause) why that line was not read.
#[derive(Debug)]
pub struct KeyFileError {
    origin: String,
    kind: KeyFileErrorKind,
    line: Option<Token>,
    message: String,
    cause: Option<Box<Error>>,
}

/// The ways a key file is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyFileErrorKind {
    /// A line is none of a private key, a public key ID or a server
    /// fingerprint.
    UnknownLine,
    /// It holds more than one line of the kind [`KeyFileError::line`] names.
    RepeatedLine,
    /// It holds no private key line.
    NoPrivateKey,
    /// The line [`KeyFileError::line`] names was not read, and
    /// [`KeyFileError::cause`] is why: an [`Error::Token`] for a line that
    /// is not its token, or an [`Error::Fault`].
    InvalidLine,
    /// The line [`KeyFileError::line`] names holds something besides its
    /// token.
    LineNotBare,
    /// The public key ID or server fingerprint line names another key than
    /// the private key's.
    Mismatch,
}

impl KeyFileError {
    pub fn kind(&self) -> KeyFileErrorKind {
        self.kind
    }

    /// What the key was read from, as the caller named it: a path, or a
    /// configuration key.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The line that was refused; `None` when no one line was
    /// ([`KeyFileErrorKind::UnknownLine`], [`KeyFileErrorKind::NoPrivateKey`]).
    pub fn line(&self) -> Option<Token> {
        self.line
    }

    /// Why the line was not read, for [`KeyFileErrorKind::InvalidLine`].
    pub fn cause(&self) -> Option<&Error> {
        self.cause.as_deref()
    }
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let origin = &self.origin;
        match self.kind {
            KeyFileErrorKind::NoPrivateKey => {
                write!(formatter, "No authentication private key found in {origin}")
            }
            _ => write!(
                formatter,
                "Invalid authentication private key in {origin}: {}",
                self.message
            ),
        }
    }
}

impl std::error::Error for KeyFileError {}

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

/// Unpadded base64url that also reads a last character whose low bits, which
/// no byte uses, are set. Only [`decode_checked`] uses it, to tell a token
/// with that one character mistyped from text that is not base64url.
const BASE64_ANY_LAST_CHARACTER: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

/// Read the `N` bytes that `text` protects with a checksum, as the token
/// `token` after `prefix`. No error echoes `text` or any character of it: it
/// may be a private key.
fn decode_checked<const N: usize>(
    text: &str,
    prefix: &str,
    token: Token,
) -> Result<Zeroizing<[u8; N]>, TokenError> {
    let what = token.title();
    let refused = |kind, message| TokenError::new(token, kind, message);
    let mistyped = || {
        refused(
            TokenErrorKind::Mistyped,
            format!("{what} checksum does not match: check it for a mistyped character"),
        )
    };
    let encoded = text.strip_prefix(prefix).ok_or_else(|| {
        refused(
            TokenErrorKind::Prefix,
            format!("{what} must start with '{prefix}'"),
        )
    })?;
    let bytes = match BASE64.decode(encoded) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(_) => {
            // A token's last character may encode fewer than six bits of
            // its bytes, and one mistyped there sets bits that no byte uses,
            // which is not valid base64url. It is still the token with one
            // character mistyped, and no token's checksum allows it.
            let whole = BASE64_ANY_LAST_CHARACTER
                .decode(encoded)
                .map(Zeroizing::new)
                .is_ok_and(|bytes| bytes.len() == N + CHECKSUM_LENGTH);
            return Err(if whole {
                mistyped()
            } else {
                refused(
                    TokenErrorKind::Encoding,
                    format!("{what} is not valid base64url"),
                )
            });
        }
    };
    if bytes.len() != N + CHECKSUM_LENGTH {
        return Err(refused(
            TokenErrorKind::Length,
            format!(
                "{what} must decode to {} bytes ({N} bytes and a {CHECKSUM_LENGTH}-byte \
                 checksum), got {}",
                N + CHECKSUM_LENGTH,
                bytes.len()
            ),
        ));
    }
    let (payload, check) = bytes.split_at(N);
    if check != checksum(prefix, payload) {
        return Err(mistyped());
    }
    let mut decoded = Zeroizing::new([0; N]);
    decoded.copy_from_slice(payload);
    Ok(decoded)
}

/// A validated ML-DSA-87 public key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey(Box<PublicKeyBytes>);

impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TokenError> {
        let bytes: PublicKeyBytes = bytes.try_into().map_err(|_| {
            TokenError::new(
                Token::PublicKey,
                TokenErrorKind::Length,
                format!(
                    "ML-DSA-87 public key must be {PUBLIC_KEY_LENGTH} bytes, got {}",
                    bytes.len()
                ),
            )
        })?;
        ParsedPublicKey::new(&ML_DSA_87, bytes).map_err(|error| {
            TokenError::new(
                Token::PublicKey,
                TokenErrorKind::InvalidKey,
                format!("Invalid ML-DSA-87 public key: {error}"),
            )
        })?;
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
    type Err = TokenError;

    fn from_str(token: &str) -> Result<Self, TokenError> {
        let refused = |kind, message| TokenError::new(Token::PublicKey, kind, message);
        let encoded = token.strip_prefix(PUBLIC_KEY_PREFIX).ok_or_else(|| {
            refused(
                TokenErrorKind::Prefix,
                format!("Public key must start with '{PUBLIC_KEY_PREFIX}'"),
            )
        })?;
        let bytes = BASE64.decode(encoded).map_err(|error| {
            refused(
                TokenErrorKind::Encoding,
                format!("Public key is not valid base64url: {error}"),
            )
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
    type Err = TokenError;

    fn from_str(text: &str) -> Result<Self, TokenError> {
        let refused = |kind, message| TokenError::new(Token::Fingerprint, kind, message);
        if text.starts_with(PUBLIC_KEY_ID_PREFIX) {
            return Err(refused(
                TokenErrorKind::OtherToken,
                format!(
                    "'{PUBLIC_KEY_ID_PREFIX}' starts a public key ID, which a server lists \
                     among its authorized clients; a server fingerprint starts with \
                     '{FINGERPRINT_PREFIX}'"
                ),
            ));
        }
        let encoded = text.strip_prefix(FINGERPRINT_PREFIX).ok_or_else(|| {
            refused(
                TokenErrorKind::Prefix,
                format!("Key fingerprint must start with '{FINGERPRINT_PREFIX}'"),
            )
        })?;
        let bytes = BASE64.decode(encoded).map_err(|error| {
            refused(
                TokenErrorKind::Encoding,
                format!("Key fingerprint is not valid base64url: {error}"),
            )
        })?;
        let hash = bytes.try_into().map_err(|bytes: Vec<u8>| {
            refused(
                TokenErrorKind::Length,
                format!(
                    "Key fingerprint must decode to {FINGERPRINT_LENGTH} bytes, got {}",
                    bytes.len()
                ),
            )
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
    type Err = TokenError;

    fn from_str(text: &str) -> Result<Self, TokenError> {
        if text.starts_with(FINGERPRINT_PREFIX) {
            return Err(TokenError::new(
                Token::PublicKeyId,
                TokenErrorKind::OtherToken,
                format!(
                    "'{FINGERPRINT_PREFIX}' starts a server fingerprint, which clients pin; a \
                     public key ID starts with '{PUBLIC_KEY_ID_PREFIX}'"
                ),
            ));
        }
        let hash = decode_checked(text, PUBLIC_KEY_ID_PREFIX, Token::PublicKeyId)?;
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
        getrandom::fill(seed.as_mut()).map_err(|error| Error::Fault {
            operation: Operation::GenerateSeed,
            message: error.to_string(),
        })?;
        Self::from_seed(&seed)
    }

    /// Expand a FIPS 204 key-generation seed. Every 32-byte seed is a valid
    /// key; this fails only if AWS-LC itself does.
    pub fn from_seed(seed: &Seed) -> Result<Self> {
        let key_pair =
            PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed).map_err(|error| Error::Fault {
                operation: Operation::ExpandSeed,
                message: error.to_string(),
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
    pub fn check_token(token: &str) -> Result<(), TokenError> {
        decode_checked::<SEED_LENGTH>(token, PRIVATE_KEY_PREFIX, Token::PrivateKey).map(|_| ())
    }

    /// Sign an application-defined domain-separated message. The signature
    /// is [`SIGNATURE_LENGTH`] bytes; signing is hedged (randomized), so two
    /// signatures of one message differ.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut signature = vec![0; SIGNATURE_LENGTH];
        self.key_pair
            .sign(message, &mut signature)
            .map_err(|error| Error::Fault {
                operation: Operation::Sign,
                message: error.to_string(),
            })?;
        Ok(signature)
    }
}

impl FromStr for PrivateKey {
    type Err = Error;

    fn from_str(token: &str) -> Result<Self> {
        let seed: Zeroizing<Seed> = decode_checked(token, PRIVATE_KEY_PREFIX, Token::PrivateKey)?;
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
    let refused = |kind, line, message: String, cause: Option<Error>| {
        Error::KeyFile(KeyFileError {
            origin: origin.to_string(),
            kind,
            line,
            message,
            cause: cause.map(Box::new),
        })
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
        let (slot, token) = if line.starts_with(PRIVATE_KEY_PREFIX) {
            (&mut private_key_line, Token::PrivateKey)
        } else if line.starts_with(PUBLIC_KEY_ID_PREFIX) {
            (&mut public_key_id_line, Token::PublicKeyId)
        } else if line.starts_with(FINGERPRINT_PREFIX) {
            (&mut fingerprint_line, Token::Fingerprint)
        } else {
            return Err(refused(
                KeyFileErrorKind::UnknownLine,
                None,
                format!(
                    "a line is none of a '{PRIVATE_KEY_PREFIX}' private key, a \
                     '{PUBLIC_KEY_ID_PREFIX}' public key ID or a \
                     '{FINGERPRINT_PREFIX}' fingerprint"
                ),
                None,
            ));
        };
        if slot.replace(line).is_some() {
            return Err(refused(
                KeyFileErrorKind::RepeatedLine,
                Some(token),
                format!("multiple {token} lines"),
                None,
            ));
        }
    }
    let private_key_line = private_key_line
        .ok_or_else(|| refused(KeyFileErrorKind::NoPrivateKey, None, String::new(), None))?;
    // Each line holds its token and nothing else.
    let bare = |line: &str, token: Token| {
        if line.contains(char::is_whitespace) {
            return Err(refused(
                KeyFileErrorKind::LineNotBare,
                Some(token),
                format!("the {token} line must hold nothing else"),
                None,
            ));
        }
        Ok(())
    };
    bare(private_key_line, Token::PrivateKey)?;
    let private_key = PrivateKey::from_str(private_key_line).map_err(|error| {
        refused(
            KeyFileErrorKind::InvalidLine,
            Some(Token::PrivateKey),
            error.to_string(),
            Some(error),
        )
    })?;
    let derived = private_key.public_key().fingerprint();
    // Each hash line must name the derived key.
    let check = |line: Option<&str>,
                 token: Token,
                 parse: fn(&str) -> Result<Fingerprint, TokenError>,
                 expected: String| {
        let Some(line) = line else { return Ok(()) };
        bare(line, token)?;
        let parsed = parse(line).map_err(|error| {
            refused(
                KeyFileErrorKind::InvalidLine,
                Some(token),
                error.to_string(),
                Some(error.into()),
            )
        })?;
        if parsed != derived {
            return Err(refused(
                KeyFileErrorKind::Mismatch,
                Some(token),
                format!(
                    "{token} line {line} does not match the private key, whose {token} is \
                     {expected}"
                ),
                None,
            ));
        }
        Ok(())
    };
    check(
        public_key_id_line,
        Token::PublicKeyId,
        |line| PublicKeyId::from_str(line).map(|id| id.fingerprint()),
        PublicKeyId::from(derived).to_string(),
    )?;
    check(
        fingerprint_line,
        Token::Fingerprint,
        Fingerprint::from_str,
        derived.to_string(),
    )?;
    Ok(private_key)
}

pub fn load_private_key(path: &Path) -> Result<PrivateKey> {
    let content = std::fs::read_to_string(path).map_err(|error| Error::ReadFile {
        kind: FileKind::PrivateKey,
        path: path.to_path_buf(),
        error,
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
        let refused = |error: Error| Error::AuthorizedClient {
            origin: origin.to_string(),
            line: line_number,
            error: Box::new(error),
        };
        let id_end = line.find(char::is_whitespace).unwrap_or(line.len());
        let (id, comment) = line.split_at(id_end);
        let id = PublicKeyId::from_str(id).map_err(|error| refused(error.into()))?;
        let client = AuthorizedClient::new(id, comment).map_err(refused)?;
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
    let content = std::fs::read_to_string(path).map_err(|error| Error::ReadFile {
        kind: FileKind::AuthorizedClients,
        path: path.to_path_buf(),
        error,
    })?;
    parse_authorized_clients(&content, &path.display().to_string())
}

fn validate_comment(comment: &str) -> Result<&str> {
    let comment = comment.trim();
    if comment.contains(['\n', '\r']) {
        return Err(Error::CommentLineBreak);
    }
    Ok(comment)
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
        for (not_a_token, kind) in [
            ("", TokenErrorKind::Prefix),
            ("nope", TokenErrorKind::Prefix),
            (encoded, TokenErrorKind::Prefix),
            // Another prefix, a public key ID, and the token not trimmed.
            (
                format!("ed25519-sec:{encoded}").as_str(),
                TokenErrorKind::Prefix,
            ),
            (id.as_str(), TokenErrorKind::Prefix),
            (format!(" {token}").as_str(), TokenErrorKind::Prefix),
            // Not base64url.
            (
                format!("{PRIVATE_KEY_PREFIX}{}", "!".repeat(48)).as_str(),
                TokenErrorKind::Encoding,
            ),
            // Nothing after the prefix, no checksum, and three bytes too
            // many.
            (PRIVATE_KEY_PREFIX, TokenErrorKind::Length),
            (bare_seed.as_str(), TokenErrorKind::Length),
            (format!("{token}AAAA").as_str(), TokenErrorKind::Length),
        ] {
            assert_eq!(refusal(not_a_token), kind, "{not_a_token}");
        }
        // A character short is not base64url, or decodes a byte short, as
        // the character now last falls.
        assert!(matches!(
            refusal(&token[..token.len() - 1]),
            TokenErrorKind::Encoding | TokenErrorKind::Length
        ));

        // Every typo of a public key ID is told as one too: its last
        // character carries bits no byte uses, and one mistyped there is not
        // base64url, yet is the ID mistyped all the same.
        for mistyped in typos(&id, PUBLIC_KEY_ID_PREFIX) {
            let refused = mistyped.parse::<PublicKeyId>().unwrap_err();
            assert_eq!(refused.kind(), TokenErrorKind::Mistyped, "{mistyped}");
        }
        let kind = |text: &str| text.parse::<PublicKeyId>().unwrap_err().kind();
        // Longer or shorter, or with a character that is not base64url, it
        // is not the ID mistyped.
        assert_eq!(kind(&format!("{id}A")), TokenErrorKind::Length);
        assert_eq!(kind(&id[..id.len() - 2]), TokenErrorKind::Length);
        assert_eq!(
            kind(&format!("{}!", &id[..id.len() - 1])),
            TokenErrorKind::Encoding
        );
    }

    /// Every refusal says what was refused and how, in the error's type and
    /// not only in its message.
    #[test]
    fn errors_say_what_was_refused_and_how() {
        // Each error crosses threads and converts into a boxed or `anyhow`
        // error, as the applications carry them.
        fn portable<T: std::error::Error + Send + Sync + 'static>() {}
        portable::<Error>();
        portable::<TokenError>();
        portable::<KeyFileError>();

        let private_key = key(42);
        let public_key = private_key.public_key();
        let token = private_key.to_token();
        let id = public_key.id().to_string();
        let fingerprint = public_key.fingerprint().to_string();
        let mistyped = |text: &str, prefix: &str| typos(text, prefix).swap_remove(0);

        // Tokens: which one, and how it was refused.
        let refused = PrivateKey::check_token(&mistyped(&token, PRIVATE_KEY_PREFIX)).unwrap_err();
        assert_eq!(
            (refused.token(), refused.kind()),
            (Token::PrivateKey, TokenErrorKind::Mistyped)
        );
        match PrivateKey::from_str(&mistyped(&token, PRIVATE_KEY_PREFIX)) {
            Err(Error::Token(error)) => assert_eq!(error, refused),
            other => panic!("{other:?}"),
        }
        let kinds = |error: TokenError| (error.token(), error.kind());
        assert_eq!(
            kinds(
                mistyped(&id, PUBLIC_KEY_ID_PREFIX)
                    .parse::<PublicKeyId>()
                    .unwrap_err()
            ),
            (Token::PublicKeyId, TokenErrorKind::Mistyped)
        );
        assert_eq!(
            kinds(fingerprint.parse::<PublicKeyId>().unwrap_err()),
            (Token::PublicKeyId, TokenErrorKind::OtherToken)
        );
        assert_eq!(
            kinds(id.parse::<Fingerprint>().unwrap_err()),
            (Token::Fingerprint, TokenErrorKind::OtherToken)
        );
        for (text, kind) in [
            ("SHA512:AAAA", TokenErrorKind::Prefix),
            ("SHA384:!!!!", TokenErrorKind::Encoding),
            ("SHA384:AAAA", TokenErrorKind::Length),
        ] {
            assert_eq!(
                kinds(text.parse::<Fingerprint>().unwrap_err()),
                (Token::Fingerprint, kind),
                "{text}"
            );
        }
        for (text, kind) in [
            ("ed25519-pub:AAAA", TokenErrorKind::Prefix),
            ("mldsa87-pub:!!!!", TokenErrorKind::Encoding),
            ("mldsa87-pub:AAAA", TokenErrorKind::Length),
        ] {
            assert_eq!(
                kinds(text.parse::<PublicKey>().unwrap_err()),
                (Token::PublicKey, kind),
                "{text}"
            );
        }
        assert_eq!(
            kinds(PublicKey::from_bytes(&[0; PUBLIC_KEY_LENGTH - 1]).unwrap_err()),
            (Token::PublicKey, TokenErrorKind::Length)
        );

        // A key file: how, which line, and why that line was not read.
        let key_file = |content: &str| match parse_private_key(content, "fixture") {
            Err(Error::KeyFile(error)) => {
                assert_eq!(error.origin(), "fixture");
                error
            }
            other => panic!("{other:?}"),
        };
        let other_id = key(1).public_key().id().to_string();
        for (content, kind, line) in [
            ("nope", KeyFileErrorKind::UnknownLine, None),
            ("# only comments\n", KeyFileErrorKind::NoPrivateKey, None),
            (
                format!("{token}\n{token}").as_str(),
                KeyFileErrorKind::RepeatedLine,
                Some(Token::PrivateKey),
            ),
            (
                format!("{id}\n{id}\n{token}").as_str(),
                KeyFileErrorKind::RepeatedLine,
                Some(Token::PublicKeyId),
            ),
            (
                format!("{fingerprint} server\n{token}").as_str(),
                KeyFileErrorKind::LineNotBare,
                Some(Token::Fingerprint),
            ),
            (
                format!("{token} alice laptop").as_str(),
                KeyFileErrorKind::LineNotBare,
                Some(Token::PrivateKey),
            ),
            (
                format!("{other_id}\n{token}").as_str(),
                KeyFileErrorKind::Mismatch,
                Some(Token::PublicKeyId),
            ),
        ] {
            let error = key_file(content);
            assert_eq!((error.kind(), error.line()), (kind, line), "{error}");
            assert!(error.cause().is_none(), "{error}");
            assert!(!error.to_string().contains(&token), "{error}");
        }
        for (content, line, cause) in [
            (
                mistyped(&token, PRIVATE_KEY_PREFIX),
                Token::PrivateKey,
                TokenErrorKind::Mistyped,
            ),
            (
                format!("{}\n{token}", mistyped(&id, PUBLIC_KEY_ID_PREFIX)),
                Token::PublicKeyId,
                TokenErrorKind::Mistyped,
            ),
            (
                format!("SHA384:AAAA\n{token}"),
                Token::Fingerprint,
                TokenErrorKind::Length,
            ),
        ] {
            let error = key_file(&content);
            assert_eq!(
                (error.kind(), error.line()),
                (KeyFileErrorKind::InvalidLine, Some(line)),
                "{error}"
            );
            match error.cause() {
                Some(Error::Token(refused)) => {
                    assert_eq!((refused.token(), refused.kind()), (line, cause));
                    assert!(error.to_string().ends_with(&refused.to_string()));
                }
                other => panic!("{other:?}"),
            }
            // The refused token is reached the same way wherever it was read.
            let refused = Error::KeyFile(error);
            assert_eq!(
                refused
                    .token_error()
                    .map(|token| (token.token(), token.kind())),
                Some((line, cause))
            );
        }

        // An authorized-clients document: where, and why.
        let document = format!(
            "# clients\n{id} alice\n{}",
            mistyped(&id, PUBLIC_KEY_ID_PREFIX)
        );
        match parse_authorized_clients(&document, "fixture") {
            Err(Error::AuthorizedClient {
                origin,
                line: 3,
                error,
                ..
            }) => {
                assert_eq!(origin, "fixture");
                assert!(matches!(
                    *error,
                    Error::Token(ref refused) if refused.kind() == TokenErrorKind::Mistyped
                ));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            parse_authorized_clients(&document, "fixture")
                .unwrap_err()
                .token_error()
                .map(TokenError::kind),
            Some(TokenErrorKind::Mistyped)
        );
        assert!(Error::CommentLineBreak.token_error().is_none());
        assert!(matches!(
            parse_authorized_clients(&format!("{id} alice\rbob"), "fixture"),
            Err(Error::AuthorizedClient { line: 1, ref error, .. })
                if matches!(**error, Error::CommentLineBreak)
        ));
        assert!(matches!(
            AuthorizedClient::new(public_key.id(), "alice\nbob"),
            Err(Error::CommentLineBreak)
        ));

        // A file that cannot be read: which kind, which path, and why.
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing");
        match load_private_key(&missing) {
            Err(Error::ReadFile {
                kind: FileKind::PrivateKey,
                path,
                error,
                ..
            }) => {
                assert_eq!(path, missing);
                assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            load_authorized_clients(&missing),
            Err(Error::ReadFile {
                kind: FileKind::AuthorizedClients,
                ..
            })
        ));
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

    /// A key file may hold both of the key's names, with `#` lines between
    /// them.
    #[test]
    fn key_file_may_hold_both_names() {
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
}
