//! Shared ML-DSA-87 authentication keys for FlexAccess applications.
//!
//! This crate owns the app-independent `mldsa87-sec:` / `mldsa87-pub:` key
//! format, key-file rendering, authorized-key parsing, and raw signing and
//! verification. Applications remain responsible for their own
//! domain-separated authentication transcripts and wire protocols.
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

use aws_lc_rs::digest::{SHA384, digest};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, ParsedPublicKey, PqdsaKeyPair};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use zeroize::Zeroizing;

pub const PRIVATE_KEY_PREFIX: &str = "mldsa87-sec:";
pub const PUBLIC_KEY_PREFIX: &str = "mldsa87-pub:";
/// The FIPS 204 key-generation seed a private key is stored as.
pub const SEED_LENGTH: usize = 32;
pub const PUBLIC_KEY_LENGTH: usize = 2592;
pub const SIGNATURE_LENGTH: usize = 4627;

/// The prefix of a public key's [`Fingerprint`].
pub const FINGERPRINT_PREFIX: &str = "SHA384:";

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
/// unpadded base64url characters. SHA-384 is the CNSA 2.0 hash, and pinning a
/// fingerprint is as strong as pinning the key itself: its second-preimage
/// resistance holds against quantum attackers too, so a peer that presents
/// its full key can be checked against the 71-character fingerprint a person
/// entered.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; FINGERPRINT_LENGTH]);

impl Fingerprint {
    /// Whether `public_key` is the key this fingerprint names.
    pub fn matches(&self, public_key: &PublicKey) -> bool {
        public_key.fingerprint() == *self
    }
}

impl FromStr for Fingerprint {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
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

    pub fn to_token(&self) -> String {
        format!("{PRIVATE_KEY_PREFIX}{}", BASE64.encode(self.seed()))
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

    pub fn authorized_key(&self, comment: &str) -> Result<AuthorizedKey> {
        AuthorizedKey::new(self.public_key(), comment)
    }

    /// Render the canonical key file with its public authorized-key entry.
    pub fn to_key_file(&self, comment: &str, created: SystemTime) -> Result<String> {
        let authorized_key = self.authorized_key(comment)?;
        Ok(format!(
            "# ML-DSA-87 authentication key\n\
             # Created: {}\n\
             # Public key: {}\n\
             {}\n",
            rfc3339_utc(created),
            authorized_key,
            self.to_token()
        ))
    }
}

impl FromStr for PrivateKey {
    type Err = Error;

    fn from_str(token: &str) -> Result<Self> {
        let encoded = token.strip_prefix(PRIVATE_KEY_PREFIX).ok_or_else(|| {
            Error::Invalid(format!(
                "Private key must start with '{PRIVATE_KEY_PREFIX}'"
            ))
        })?;
        let bytes = Zeroizing::new(BASE64.decode(encoded).map_err(|error| {
            Error::Invalid(format!("Private key is not valid base64url: {error}"))
        })?);
        let seed: &Seed = bytes.as_slice().try_into().map_err(|_| {
            Error::Invalid(format!(
                "ML-DSA-87 private key must decode to {SEED_LENGTH} bytes, got {}",
                bytes.len()
            ))
        })?;
        Self::from_seed(seed)
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey([REDACTED])")
    }
}

/// A public key plus its optional authorized-keys comment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedKey {
    public_key: PublicKey,
    comment: String,
}

impl AuthorizedKey {
    pub fn new(public_key: PublicKey, comment: &str) -> Result<Self> {
        let comment = validate_comment(comment)?;
        Ok(Self {
            public_key,
            comment: comment.to_string(),
        })
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    pub fn comment(&self) -> &str {
        &self.comment
    }
}

impl fmt::Display for AuthorizedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.public_key)?;
        if !self.comment.is_empty() {
            write!(f, " {}", self.comment)?;
        }
        Ok(())
    }
}

/// ML-DSA-87 public keys accepted by an application, indexed by raw key bytes.
#[derive(Clone, Default)]
pub struct AuthorizedKeys {
    keys: HashMap<PublicKey, String>,
}

impl AuthorizedKeys {
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn comment(&self, public_key: &PublicKey) -> Option<&str> {
        self.keys.get(public_key).map(String::as_str)
    }

    pub fn contains(&self, public_key: &PublicKey) -> bool {
        self.keys.contains_key(public_key)
    }

    pub fn iter(&self) -> impl Iterator<Item = AuthorizedKey> + '_ {
        self.keys.iter().map(|(public_key, comment)| AuthorizedKey {
            public_key: public_key.clone(),
            comment: comment.clone(),
        })
    }
}

impl fmt::Debug for AuthorizedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedKeys")
            .field("key_count", &self.keys.len())
            .finish()
    }
}

/// Parse a bare private-key token or a complete generated key file.
pub fn parse_private_key(content: &str, origin: &str) -> Result<PrivateKey> {
    let mut private_key_line = None;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if private_key_line.is_some() {
            return Err(Error::Invalid(format!(
                "Invalid authentication private key in {origin}: multiple key lines"
            )));
        }
        private_key_line = Some(line);
    }
    let private_key_line = private_key_line.ok_or_else(|| {
        Error::Invalid(format!("No authentication private key found in {origin}"))
    })?;
    PrivateKey::from_str(private_key_line).map_err(|error| {
        Error::Invalid(format!(
            "Invalid authentication private key in {origin}: {error}"
        ))
    })
}

pub fn load_private_key(path: &Path) -> Result<PrivateKey> {
    let content = std::fs::read_to_string(path).map_err(|source| Error::ReadFile {
        kind: "private key",
        path: path.to_path_buf(),
        source,
    })?;
    parse_private_key(&content, &path.display().to_string())
}

/// Parse an authorized-keys document. Blank lines and lines whose first
/// non-whitespace character is `#` are ignored. The first whitespace-delimited
/// field is the public-key token; the rest is its optional comment.
pub fn parse_authorized_keys(content: &str, origin: &str) -> Result<AuthorizedKeys> {
    let mut keys = HashMap::new();
    for (index, line) in content.lines().enumerate() {
        let line_number = index + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let token_end = line.find(char::is_whitespace).unwrap_or(line.len());
        let (token, comment) = line.split_at(token_end);
        let comment = comment.trim();
        let public_key = PublicKey::from_str(token).map_err(|error| {
            Error::Invalid(format!(
                "Invalid authorized key at {origin}:{line_number}: {error}"
            ))
        })?;
        let authorized_key = AuthorizedKey::new(public_key, comment).map_err(|error| {
            Error::Invalid(format!(
                "Invalid authorized key at {origin}:{line_number}: {error}"
            ))
        })?;
        keys.insert(authorized_key.public_key, authorized_key.comment);
    }
    Ok(AuthorizedKeys { keys })
}

pub fn parse_authorized_key_entries(entries: &[String], origin: &str) -> Result<AuthorizedKeys> {
    parse_authorized_keys(&entries.join("\n"), origin)
}

pub fn load_authorized_keys(path: &Path) -> Result<AuthorizedKeys> {
    let content = std::fs::read_to_string(path).map_err(|source| Error::ReadFile {
        kind: "authorized keys",
        path: path.to_path_buf(),
        source,
    })?;
    parse_authorized_keys(&content, &path.display().to_string())
}

/// Derive an authorized-key entry from a generated key file. A supplied
/// comment overrides the header comment. Without one, a matching
/// `# Public key:` header contributes its comment; a stale header is ignored.
pub fn authorized_key_from_private_file(
    content: &str,
    origin: &str,
    comment: Option<&str>,
) -> Result<AuthorizedKey> {
    let private_key = parse_private_key(content, origin)?;
    let public_key = private_key.public_key();
    let comment = match comment {
        Some(comment) => validate_comment(comment)?.to_string(),
        None => header_comment(content, &public_key).unwrap_or_default(),
    };
    AuthorizedKey::new(public_key, &comment)
}

fn header_comment(content: &str, public_key: &PublicKey) -> Option<String> {
    let public_key = public_key.to_token();
    content.lines().find_map(|line| {
        let header = line.trim().strip_prefix("# Public key:")?.trim_start();
        let comment = header.strip_prefix(&public_key)?;
        let comment = comment.strip_prefix(char::is_whitespace)?.trim();
        Some(comment.to_string())
    })
}

fn validate_comment(comment: &str) -> Result<&str> {
    let comment = comment.trim();
    if comment.contains(['\n', '\r']) {
        return Err(Error::Invalid(
            "Authorized-key comment must not contain line breaks".to_string(),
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

/// Shared implementation for application and standalone `generate-auth-key`
/// commands.
#[cfg(feature = "commands")]
pub fn generate_auth_key_command(
    output: Option<&Path>,
    force: bool,
    comment: &str,
    json: bool,
) -> Result<()> {
    let private_key = PrivateKey::generate()?;
    if json {
        let authorized_key = private_key.authorized_key(comment)?.to_string();
        println!(
            "{}",
            serde_json::json!({
                "authorized_key": authorized_key,
                "private_key": private_key.to_token(),
            })
        );
        return Ok(());
    }

    let key_file = private_key.to_key_file(comment, SystemTime::now())?;
    if let Some(path) = output.filter(|path| path.as_os_str() != "-") {
        write_private_key_file(path, &key_file, force)?;
    } else {
        print!("{key_file}");
    }
    Ok(())
}

/// Shared implementation for application and standalone `show-auth-key`
/// commands. With `fingerprint`, it prints the key's [`Fingerprint`] — what a
/// peer pins — in place of the authorized-key entry; that depends on the key
/// alone, so the file's header comment is never read for it.
#[cfg(feature = "commands")]
pub fn show_auth_key_command(
    path: &Path,
    comment: Option<&str>,
    fingerprint: bool,
    json: bool,
) -> Result<()> {
    if fingerprint {
        let fingerprint = load_private_key(path)?
            .public_key()
            .fingerprint()
            .to_string();
        if json {
            println!("{}", serde_json::json!({ "fingerprint": fingerprint }));
        } else {
            println!("{fingerprint}");
        }
        return Ok(());
    }
    let content = std::fs::read_to_string(path).map_err(|source| Error::ReadFile {
        kind: "private key",
        path: path.to_path_buf(),
        source,
    })?;
    let authorized_key =
        authorized_key_from_private_file(&content, &path.display().to_string(), comment)?
            .to_string();
    if json {
        println!(
            "{}",
            serde_json::json!({ "authorized_key": authorized_key })
        );
    } else {
        println!("{authorized_key}");
    }
    Ok(())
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

        assert_eq!(private_token.len(), PRIVATE_KEY_PREFIX.len() + 43);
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
    /// (Python `cryptography` and Node.js, which the key scripts use).
    #[test]
    fn seed_expansion_matches_other_implementations() {
        assert_eq!(
            key(42).public_key().fingerprint().to_string(),
            "SHA384:_5PxdZN4c1bbILDQ2xYqCdlR7RkSmyHgsGwAsW-IQyc8HwliX01KUeAhxbp1EUT3"
        );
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

    #[test]
    fn key_file_and_authorized_keys_round_trip() {
        let private_key = key(42);
        let file = private_key.to_key_file("alice laptop", UNIX_EPOCH).unwrap();
        let parsed = parse_private_key(&file, "fixture").unwrap();
        let entry = authorized_key_from_private_file(&file, "fixture", None).unwrap();
        let authorized = parse_authorized_keys(&entry.to_string(), "fixture").unwrap();

        assert!(file.starts_with("# ML-DSA-87 authentication key\n"));
        assert_eq!(parsed.to_token(), private_key.to_token());
        assert_eq!(entry.comment(), "alice laptop");
        assert_eq!(
            authorized.comment(&private_key.public_key()),
            Some("alice laptop")
        );
    }

    #[test]
    fn authorized_keys_accept_whitespace_and_comments() {
        let a = key(1);
        let b = key(2);
        let content = format!(
            "  # clients\n\n{}\n\t{}   bob workstation  \n",
            a.public_key(),
            b.public_key()
        );
        let authorized = parse_authorized_keys(&content, "fixture").unwrap();

        assert_eq!(authorized.len(), 2);
        assert_eq!(authorized.comment(&a.public_key()), Some(""));
        assert_eq!(authorized.comment(&b.public_key()), Some("bob workstation"));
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
        assert!(key(1).authorized_key("alice\nbob").is_err());
        assert!(parse_private_key("mldsa87-sec:AA\nmldsa87-sec:AA", "fixture").is_err());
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
    fn stale_public_header_does_not_supply_a_comment() {
        let private_key = key(42);
        let other = key(43);
        let content = format!(
            "# Public key: {} wrong comment\n{}\n",
            other.public_key(),
            private_key.to_token()
        );
        let entry = authorized_key_from_private_file(&content, "fixture", None).unwrap();

        assert_eq!(entry.public_key(), &private_key.public_key());
        assert_eq!(entry.comment(), "");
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
    fn command_writes_a_parseable_private_key_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("client.key");
        generate_auth_key_command(Some(&path), false, "alice", false).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        let private_key = parse_private_key(&content, "fixture").unwrap();
        assert_eq!(
            authorized_key_from_private_file(&content, "fixture", None).unwrap(),
            private_key.authorized_key("alice").unwrap()
        );
    }

    /// The fingerprint depends on the key alone: a header comment the
    /// authorized-key output would refuse does not stop it.
    #[cfg(feature = "commands")]
    #[test]
    fn fingerprint_command_ignores_the_header_comment() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("server.key");
        let private_key = PrivateKey::generate().unwrap();
        let content = format!(
            "# Public key: {} bad\rcomment\n{}\n",
            private_key.public_key().to_token(),
            private_key.to_token()
        );
        std::fs::write(&path, &content).unwrap();
        assert!(authorized_key_from_private_file(&content, "fixture", None).is_err());
        show_auth_key_command(&path, None, true, false).unwrap();
        show_auth_key_command(&path, None, true, true).unwrap();
    }

    #[test]
    fn formats_the_unix_epoch() {
        assert_eq!(rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00Z");
    }
}
