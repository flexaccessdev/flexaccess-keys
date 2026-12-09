//! The `flexaccess-keys` CLI: generate a client's or a server's key, and
//! print the name of one.
//!
//! The library owns the key format. What is here is the tool's own, and no
//! part of the library's API: the text of a generated key file, writing it
//! to disk, and what each command prints.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use clap::{Parser, Subcommand};
use flexaccess_keys::{PrivateKey, PublicKey, load_private_key};

#[derive(Parser)]
#[command(name = "flexaccess-keys")]
#[command(version)]
#[command(about = "Manage shared FlexAccess ML-DSA-87 authentication keys")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

// Each variant is a command's name, and every command acts on a key.
#[allow(clippy::enum_variant_names)]
#[derive(Subcommand)]
enum Command {
    /// Generate a client's ML-DSA-87 authentication private key, with the
    /// public key ID a server lists among its authorized clients
    GenerateClientKey {
        /// Path where the private key file is saved ("-" means stdout)
        #[arg(short, long, conflicts_with = "json")]
        output: Option<PathBuf>,

        /// Overwrite an existing output file
        #[arg(long, requires = "output")]
        force: bool,

        /// Print the public key ID and private key as JSON
        #[arg(long)]
        json: bool,
    },

    /// Generate a server's ML-DSA-87 authentication private key, with the
    /// server fingerprint its clients pin
    GenerateServerKey {
        /// Path where the private key file is saved ("-" means stdout)
        #[arg(short, long, conflicts_with = "json")]
        output: Option<PathBuf>,

        /// Overwrite an existing output file
        #[arg(long, requires = "output")]
        force: bool,

        /// Print the server fingerprint and private key as JSON
        #[arg(long)]
        json: bool,
    },

    /// Print a client private key file's public key ID, to add to a server's
    /// authorized-clients file
    ShowClientKey {
        /// Path to the ML-DSA-87 authentication private key file
        #[arg(long)]
        private_key_file: PathBuf,

        /// Print the public key ID as JSON
        #[arg(long)]
        json: bool,
    },

    /// Print a server private key file's server fingerprint, for its clients
    /// to pin
    ShowServerKey {
        /// Path to the ML-DSA-87 authentication private key file
        #[arg(long)]
        private_key_file: PathBuf,

        /// Print the server fingerprint as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug)]
enum Error {
    /// The library refused a key or could not read its file.
    Keys(flexaccess_keys::Error),
    WriteFile {
        path: PathBuf,
        source: std::io::Error,
    },
    FileExists(PathBuf),
}

type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keys(error) => error.fmt(formatter),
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

impl From<flexaccess_keys::Error> for Error {
    fn from(error: flexaccess_keys::Error) -> Self {
        Self::Keys(error)
    }
}

/// The role a command acts for, which decides the one name of a key it
/// gives: a client's key is named by its public key ID, a server's by its
/// server fingerprint.
#[derive(Clone, Copy)]
enum Role {
    Client,
    Server,
}

impl Role {
    /// The JSON field that holds `public_key`'s name in this role, and the
    /// name.
    fn name(self, public_key: &PublicKey) -> (&'static str, String) {
        match self {
            Role::Client => ("public_key_id", public_key.id().to_string()),
            Role::Server => ("fingerprint", public_key.fingerprint().to_string()),
        }
    }

    /// The key file a `generate` command writes for this role.
    fn key_file(self, private_key: &PrivateKey, created: SystemTime) -> String {
        match self {
            Role::Client => client_key_file(private_key, created),
            Role::Server => server_key_file(private_key, created),
        }
    }
}

/// A client's key file: the key's public key ID, which a server lists among
/// its authorized clients, and its private token, each on a line of its own,
/// with `#` lines explaining them. It holds no server fingerprint, which a
/// client's key has no use for.
fn client_key_file(private_key: &PrivateKey, created: SystemTime) -> String {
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
        private_key.public_key().id(),
        private_key.to_token()
    )
}

/// A server's key file: the key's server fingerprint, which the server's
/// clients pin, and its private token, each on a line of its own, with `#`
/// lines explaining them. It holds no public key ID, which a server's key
/// has no use for.
fn server_key_file(private_key: &PrivateKey, created: SystemTime) -> String {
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
        private_key.public_key().fingerprint(),
        private_key.to_token()
    )
}

/// Write a private key file without overwriting by default. On Unix the file
/// is created and retained with mode `0600`, including forced overwrites,
/// which replace the target atomically via a temporary file.
fn write_private_key_file(path: &Path, content: &str, force: bool) -> Result<()> {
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

/// `generate-client-key` and `generate-server-key`: generate a key and write
/// the role's key file to `output`, or to stdout when there is none or it is
/// `-`. With `json`, print the key's name in that role and its private token
/// as one JSON object instead.
fn generate_key(role: Role, output: Option<&Path>, force: bool, json: bool) -> Result<()> {
    let private_key = PrivateKey::generate()?;
    if json {
        let (field, name) = role.name(&private_key.public_key());
        println!(
            "{}",
            serde_json::json!({ field: name, "private_key": private_key.to_token() })
        );
        return Ok(());
    }
    let key_file = role.key_file(&private_key, SystemTime::now());
    if let Some(path) = output.filter(|path| path.as_os_str() != "-") {
        write_private_key_file(path, &key_file, force)?;
    } else {
        print!("{key_file}");
    }
    Ok(())
}

/// `show-client-key` and `show-server-key`: print the name, in that role, of
/// the key in a private key file. A key has no role of its own, so either
/// command reads any key file.
fn show_key(role: Role, path: &Path, json: bool) -> Result<()> {
    let (field, name) = role.name(&load_private_key(path)?.public_key());
    if json {
        println!("{}", serde_json::json!({ field: name }));
    } else {
        println!("{name}");
    }
    Ok(())
}

/// Format a timestamp as an RFC 3339 UTC instant.
fn rfc3339_utc(time: SystemTime) -> String {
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

/// Expand a leading `~` so quoted paths like `"~/keys/client.key"` work even
/// though the shell never saw the tilde.
fn expand_tilde(path: PathBuf) -> PathBuf {
    let home = || {
        let variable = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        std::env::var_os(variable).map(PathBuf::from)
    };
    match path.to_str() {
        Some("~") => home().unwrap_or(path),
        Some(text) => match text
            .strip_prefix("~/")
            .and_then(|rest| Some(home()?.join(rest)))
        {
            Some(expanded) => expanded,
            None => path,
        },
        None => path,
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    match Args::parse().command {
        Command::GenerateClientKey {
            output,
            force,
            json,
        } => generate_key(
            Role::Client,
            output.map(expand_tilde).as_deref(),
            force,
            json,
        ),
        Command::GenerateServerKey {
            output,
            force,
            json,
        } => generate_key(
            Role::Server,
            output.map(expand_tilde).as_deref(),
            force,
            json,
        ),
        Command::ShowClientKey {
            private_key_file,
            json,
        } => show_key(Role::Client, &expand_tilde(private_key_file), json),
        Command::ShowServerKey {
            private_key_file,
            json,
        } => show_key(Role::Server, &expand_tilde(private_key_file), json),
    }
}

#[cfg(test)]
mod tests {
    use flexaccess_keys::{
        FINGERPRINT_PREFIX, Fingerprint, PUBLIC_KEY_ID_PREFIX, SEED_LENGTH,
        parse_authorized_clients, parse_private_key,
    };

    use super::*;

    fn key(byte: u8) -> PrivateKey {
        PrivateKey::from_seed(&[byte; SEED_LENGTH]).unwrap()
    }

    #[test]
    fn client_key_file_round_trips_and_its_id_line_is_an_entry() {
        let private_key = key(42);
        let entry = private_key.public_key().id();
        let file = client_key_file(&private_key, UNIX_EPOCH);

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
        let file = server_key_file(&private_key, UNIX_EPOCH);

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

    #[test]
    fn generate_writes_a_key_file_naming_the_key_for_that_role_only() {
        let directory = tempfile::tempdir().unwrap();

        let client = directory.path().join("client.key");
        generate_key(Role::Client, Some(&client), false, false).unwrap();
        let content = std::fs::read_to_string(&client).unwrap();
        let public_key = parse_private_key(&content, "fixture").unwrap().public_key();
        let id = public_key.id().to_string();
        assert!(content.lines().any(|line| line == id));
        assert!(!content.contains(FINGERPRINT_PREFIX));

        let server = directory.path().join("server.key");
        generate_key(Role::Server, Some(&server), false, false).unwrap();
        let content = std::fs::read_to_string(&server).unwrap();
        let public_key = parse_private_key(&content, "fixture").unwrap().public_key();
        let fingerprint = public_key.fingerprint().to_string();
        assert!(content.lines().any(|line| line == fingerprint));
        assert!(!content.contains(PUBLIC_KEY_ID_PREFIX));

        // A key has no role of its own: either file shows either name.
        for path in [&client, &server] {
            for role in [Role::Client, Role::Server] {
                for json in [false, true] {
                    show_key(role, path, json).unwrap();
                }
            }
        }
    }

    #[test]
    fn formats_the_unix_epoch() {
        assert_eq!(rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00Z");
    }
}
