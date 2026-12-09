use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "flexaccess-keys")]
#[command(version)]
#[command(about = "Manage shared FlexAccess ML-DSA-87 authentication keys")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate an ML-DSA-87 authentication private key
    GenerateAuthKey {
        /// Path where the private key file is saved ("-" means stdout)
        #[arg(short, long, conflicts_with = "json")]
        output: Option<PathBuf>,

        /// Overwrite an existing output file
        #[arg(long, requires = "output")]
        force: bool,

        /// Print the public key ID, server fingerprint and private key as JSON
        #[arg(long)]
        json: bool,
    },

    /// Print a private key file's public key ID, to add to a server's
    /// authorized-clients file
    ShowAuthKey {
        /// Path to the ML-DSA-87 authentication private key file
        #[arg(long)]
        private_key_file: PathBuf,

        /// Print the key's server fingerprint, which clients pin, instead of
        /// its public key ID
        #[arg(long)]
        fingerprint: bool,

        /// Print the public key ID (or server fingerprint) as JSON
        #[arg(long)]
        json: bool,
    },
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

fn run() -> flexaccess_keys::Result<()> {
    match Args::parse().command {
        Command::GenerateAuthKey {
            output,
            force,
            json,
        } => flexaccess_keys::generate_auth_key_command(
            output.map(expand_tilde).as_deref(),
            force,
            json,
        ),
        Command::ShowAuthKey {
            private_key_file,
            fingerprint,
            json,
        } => flexaccess_keys::show_auth_key_command(
            &expand_tilde(private_key_file),
            fingerprint,
            json,
        ),
    }
}
