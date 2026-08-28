//! Where the Recovery Key lives on this device, and how it is protected.
//!
//! §9 is specific about what a device should persist. The safest ordinary
//! persisted object is a least-authority device grant, not the root itself, and
//! a root-enabled device is the highest-convenience, highest-consequence option
//! on the list. This CLI is the hardened profile, so it supports the root-enabled
//! level — and it makes the consequence explicit at the moment the choice is
//! made, rather than in documentation nobody reads.
//!
//! Three ways to supply a Recovery Key, in the order they are tried:
//!
//! 1. `--recovery-key`, for scripting. It appears in the process table and in
//!    shell history, and the help text says so.
//! 2. `$FUBIX_RECOVERY_KEY`, which does not appear in `ps` but is inherited by
//!    every child process.
//! 3. A key file, wrapped under an Argon2id passphrase by default. Plaintext
//!    storage requires the CLI's explicit unsafe opt-out.
//!
//! A wrapped key file is not a second factor against someone who has the file and
//! the passphrase. It raises the cost of an offline attack on a stolen file, and
//! that is all it claims.

use std::path::{Path, PathBuf};

use fubix_proto::codec::{Decode, Encode, Reader, Writer};
use fubix_proto::crypto::{SymmetricKey, aead, random};
use fubix_proto::keys::{RecoveryKey, passphrase_wrapping_key};
use fubix_proto::recovery;

use crate::error::{CliError, Result};

/// Argon2id memory cost for a wrapped key file, in kibibytes.
///
/// 256 MiB, as §5 of the reviewed report recommends. It is a real cost on a
/// low-end phone. The CLI is a desktop tool and uses it by default.
pub(crate) const WRAP_MEMORY_KIB: u32 = 256 * 1024;
/// Argon2id passes for a wrapped key file.
pub(crate) const WRAP_PASSES: u32 = 3;

const WRAP_AAD: &[u8] = b"fubix/recovery-keyfile-v5";

/// A Recovery Key as it is stored on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyFile {
    /// Stored in the clear, protected only by file permissions.
    Plain { encoded: String },
    /// Wrapped under a passphrase.
    Wrapped {
        salt: [u8; 16],
        memory_kib: u32,
        passes: u32,
        sealed: Vec<u8>,
    },
}

impl Encode for KeyFile {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        match self {
            Self::Plain { encoded } => {
                map.key(1).uint(1);
                map.key(2).text(encoded);
            }
            Self::Wrapped {
                salt,
                memory_kib,
                passes,
                sealed,
            } => {
                map.key(1).uint(2);
                let mut inner = map.key(2).map(4);
                inner.key(1).bytes(salt);
                inner.key(2).uint(u64::from(*memory_kib));
                inner.key(3).uint(u64::from(*passes));
                inner.key(4).bytes(sealed);
                inner.finish();
            }
        }
        map.finish();
    }
}

impl Decode for KeyFile {
    fn decode(reader: &mut Reader<'_>) -> fubix_proto::codec::Result<Self> {
        let mut map = reader.map()?;
        let tag = map.key(1)?.uint()?;
        let value = map.key(2)?;
        let file = match tag {
            1 => Self::Plain {
                encoded: value.text_max(256)?.to_owned(),
            },
            2 => {
                let mut inner = value.map()?;
                let salt = inner.key(1)?.byte_array::<16>()?;
                let memory_kib = inner.key(2)?.u32()?;
                let passes = inner.key(3)?.u32()?;
                let sealed = inner.key(4)?.bytes_max(256)?.to_vec();
                inner.end()?;
                Self::Wrapped {
                    salt,
                    memory_kib,
                    passes,
                    sealed,
                }
            }
            _ => {
                return Err(fubix_proto::codec::CodecError::Invalid(
                    "unknown key file kind",
                ));
            }
        };
        map.end()?;
        Ok(file)
    }
}

/// Writes a Recovery Key to `path`, optionally wrapped under `passphrase`.
pub(crate) fn write(path: &Path, key: &RecoveryKey, passphrase: Option<&str>) -> Result<()> {
    let file = match passphrase {
        None => KeyFile::Plain {
            encoded: recovery::encode(key),
        },
        Some(phrase) => {
            let salt = random::random_array::<16>()?;
            let wrapping = passphrase_wrapping_key(phrase, &salt, WRAP_MEMORY_KIB, WRAP_PASSES)
                .ok_or(CliError::Passphrase)?;
            KeyFile::Wrapped {
                salt,
                memory_kib: WRAP_MEMORY_KIB,
                passes: WRAP_PASSES,
                sealed: aead::seal(&wrapping, WRAP_AAD, key.expose())?,
            }
        }
    };

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, file.to_canonical())?;
    restrict_permissions(path)?;
    Ok(())
}

/// Reads a Recovery Key from `path`, prompting for a passphrase if it is wrapped.
pub(crate) fn read(path: &Path, passphrase: Option<&str>) -> Result<RecoveryKey> {
    let bytes = std::fs::read(path)?;
    let file = KeyFile::from_canonical(&bytes).map_err(|_| CliError::KeyFileMalformed)?;
    match file {
        KeyFile::Plain { encoded } => recovery::decode(&encoded).map_err(CliError::from),
        KeyFile::Wrapped {
            salt,
            memory_kib,
            passes,
            sealed,
        } => {
            let phrase = match passphrase {
                Some(phrase) => phrase.to_owned(),
                None => rpassword::prompt_password("Passphrase for the key file: ")?,
            };
            let wrapping = passphrase_wrapping_key(&phrase, &salt, memory_kib, passes)
                .ok_or(CliError::Passphrase)?;
            let opened =
                aead::open(&wrapping, WRAP_AAD, &sealed).map_err(|_| CliError::Passphrase)?;
            let secret = SymmetricKey::from_slice(&opened).ok_or(CliError::KeyFileMalformed)?;
            Ok(RecoveryKey::from_secret(secret))
        }
    }
}

/// Whether a key file at `path` is passphrase-wrapped.
pub(crate) fn is_wrapped(path: &Path) -> Result<bool> {
    let bytes = std::fs::read(path)?;
    let file = KeyFile::from_canonical(&bytes).map_err(|_| CliError::KeyFileMalformed)?;
    Ok(matches!(file, KeyFile::Wrapped { .. }))
}

/// The default key-file location.
pub(crate) fn default_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("fubix")
        .join("recovery.key")
}

/// The default local-state location.
pub(crate) fn default_state_path() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("fubix")
        .join("state.redb")
}

/// Restricts a file to its owner where the platform supports it.
#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut permissions = std::fs::metadata(path)?.permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(path, permissions)?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_key_file_round_trips() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("recovery.key");
        let key = RecoveryKey::generate().unwrap();

        write(&path, &key, None).unwrap();
        assert!(!is_wrapped(&path).unwrap());
        assert_eq!(read(&path, None).unwrap().expose(), key.expose());
    }

    #[test]
    fn a_wrapped_key_file_needs_its_passphrase() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("recovery.key");
        let key = RecoveryKey::generate().unwrap();

        // Cheap parameters: the property under test is the wrapping, not its cost.
        let salt = [7u8; 16];
        let wrapping = passphrase_wrapping_key("correct horse", &salt, 1024, 1).unwrap();
        let file = KeyFile::Wrapped {
            salt,
            memory_kib: 1024,
            passes: 1,
            sealed: aead::seal(&wrapping, WRAP_AAD, key.expose()).unwrap(),
        };
        std::fs::write(&path, file.to_canonical()).unwrap();

        assert!(is_wrapped(&path).unwrap());
        assert_eq!(
            read(&path, Some("correct horse")).unwrap().expose(),
            key.expose()
        );
        assert!(matches!(
            read(&path, Some("wrong")),
            Err(CliError::Passphrase)
        ));
    }

    #[test]
    fn a_malformed_key_file_is_reported_rather_than_guessed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("recovery.key");
        std::fs::write(&path, b"not a key file").unwrap();
        assert!(matches!(read(&path, None), Err(CliError::KeyFileMalformed)));
    }

    #[cfg(unix)]
    #[test]
    fn key_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("recovery.key");
        write(&path, &RecoveryKey::generate().unwrap(), None).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_wrapped_file_contains_no_recovery_key_material() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("recovery.key");
        let key = RecoveryKey::generate().unwrap();
        let salt = [1u8; 16];
        let wrapping = passphrase_wrapping_key("phrase", &salt, 1024, 1).unwrap();
        let file = KeyFile::Wrapped {
            salt,
            memory_kib: 1024,
            passes: 1,
            sealed: aead::seal(&wrapping, WRAP_AAD, key.expose()).unwrap(),
        };
        std::fs::write(&path, file.to_canonical()).unwrap();

        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(32).any(|window| window == key.expose()));
        assert!(!String::from_utf8_lossy(&raw).contains(&recovery::encode(&key)));
    }
}
