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

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use fubix_proto::codec::{Decode, Encode, Reader, Writer};
use fubix_proto::crypto::{SymmetricKey, aead, random};
use fubix_proto::keys::{RecoveryKey, passphrase_wrapping_key};
use fubix_proto::recovery;
use zeroize::Zeroizing;

use crate::error::{CliError, Result};

/// Argon2id memory cost for a wrapped key file, in kibibytes.
///
/// 256 MiB, as §5 of the reviewed report recommends. It is a real cost on a
/// low-end phone. The CLI is a desktop tool and uses it by default.
#[cfg_attr(test, allow(dead_code))]
pub(crate) const WRAP_MEMORY_KIB: u32 = 256 * 1024;
/// Argon2id passes for a wrapped key file.
#[cfg_attr(test, allow(dead_code))]
pub(crate) const WRAP_PASSES: u32 = 3;

const MAX_KEYFILE_BYTES: u64 = 4096;

/// A Recovery Key as it is stored on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyFile {
    /// Stored in the clear, protected only by file permissions.
    Plain { encoded: Zeroizing<String> },
    /// Wrapped under a passphrase.
    Wrapped {
        salt: [u8; 16],
        profile: KdfProfile,
        sealed: Zeroizing<Vec<u8>>,
    },
}

/// A closed set of locally supported KDF cost profiles. Untrusted keyfile
/// bytes can select a name, never raw allocation or iteration counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KdfProfile {
    Desktop = 1,
}

impl KdfProfile {
    const fn parameters(self) -> (u32, u32) {
        match self {
            Self::Desktop => {
                #[cfg(test)]
                {
                    (1024, 1)
                }
                #[cfg(not(test))]
                {
                    (WRAP_MEMORY_KIB, WRAP_PASSES)
                }
            }
        }
    }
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
                profile,
                sealed,
            } => {
                map.key(1).uint(2);
                let mut inner = map.key(2).map(3);
                inner.key(1).bytes(salt);
                inner.key(2).uint(*profile as u64);
                inner.key(3).bytes(sealed);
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
                encoded: Zeroizing::new(value.text_max(256)?.to_owned()),
            },
            2 => {
                let mut inner = value.map()?;
                let salt = inner.key(1)?.byte_array::<16>()?;
                let profile = match inner.key(2)?.uint()? {
                    1 => KdfProfile::Desktop,
                    _ => {
                        return Err(fubix_proto::codec::CodecError::Invalid(
                            "unknown key-file KDF profile",
                        ));
                    }
                };
                let sealed = Zeroizing::new(inner.key(3)?.bytes_max(256)?.to_vec());
                inner.end()?;
                Self::Wrapped {
                    salt,
                    profile,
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
            encoded: Zeroizing::new(recovery::encode(key)),
        },
        Some(phrase) => {
            let salt = random::random_array::<16>()?;
            let profile = KdfProfile::Desktop;
            let (memory_kib, passes) = profile.parameters();
            let wrapping = passphrase_wrapping_key(phrase, &salt, memory_kib, passes)
                .ok_or(CliError::Passphrase)?;
            KeyFile::Wrapped {
                salt,
                profile,
                sealed: Zeroizing::new(aead::seal(
                    &wrapping,
                    fubix_proto::labels::RECOVERY_KEYFILE_AAD,
                    key.expose(),
                )?),
            }
        }
    };

    let encoded = Zeroizing::new(file.to_canonical());
    atomic_write(path, &encoded)
}

/// Reads a Recovery Key from `path`, prompting for a passphrase if it is wrapped.
pub(crate) fn read(path: &Path, passphrase: Option<&str>) -> Result<RecoveryKey> {
    let bytes = Zeroizing::new(read_regular_file(path)?);
    let file = KeyFile::from_canonical(&bytes).map_err(|_| CliError::KeyFileMalformed)?;
    match &file {
        KeyFile::Plain { encoded } => recovery::decode(encoded).map_err(CliError::from),
        KeyFile::Wrapped {
            salt,
            profile,
            sealed,
        } => {
            let phrase = Zeroizing::new(match passphrase {
                Some(phrase) => phrase.to_owned(),
                None => rpassword::prompt_password("Passphrase for the key file: ")?,
            });
            let (memory_kib, passes) = profile.parameters();
            let wrapping = passphrase_wrapping_key(&phrase, salt, memory_kib, passes)
                .ok_or(CliError::Passphrase)?;
            let opened = Zeroizing::new(
                aead::open(&wrapping, fubix_proto::labels::RECOVERY_KEYFILE_AAD, sealed)
                    .map_err(|_| CliError::Passphrase)?,
            );
            let secret = SymmetricKey::from_slice(&opened).ok_or(CliError::KeyFileMalformed)?;
            Ok(RecoveryKey::from_secret(secret))
        }
    }
}

/// Whether a key file at `path` is passphrase-wrapped.
pub(crate) fn is_wrapped(path: &Path) -> Result<bool> {
    let bytes = Zeroizing::new(read_regular_file(path)?);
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

/// The default CLI config-file location.
pub(crate) fn default_config_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("fubix")
        .join("config.toml")
}

/// Reads a passphrase from a regular file (bounded to 4096 bytes), stripping one
/// trailing newline (`\n` or `\r\n`).
pub(crate) fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(path)?;
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut file)
        .take(MAX_KEYFILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_KEYFILE_BYTES {
        return Err(CliError::Usage("passphrase file exceeds 4096 bytes".into()));
    }
    let text = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *bytes))
            .map_err(|_| CliError::Usage("passphrase file is not valid UTF-8".into()))?,
    );
    Ok(Zeroizing::new(
        text.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}

/// Reads a passphrase from an already-open file descriptor (Unix only, via
/// `/dev/fd/<fd>` without `unsafe`), stripping one trailing newline.
#[cfg(unix)]
pub(crate) fn read_passphrase_fd(fd: i32) -> Result<Zeroizing<String>> {
    if fd < 0 {
        return Err(CliError::Usage(
            "passphrase file descriptor must be non-negative".into(),
        ));
    }
    let dev_fd = PathBuf::from(format!("/dev/fd/{fd}"));
    let mut file = match std::fs::File::open(&dev_fd) {
        Ok(file) => file,
        Err(_) => std::fs::File::open(format!("/proc/self/fd/{fd}"))?,
    };
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut file)
        .take(MAX_KEYFILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_KEYFILE_BYTES {
        return Err(CliError::Usage(
            "passphrase input exceeds 4096 bytes".into(),
        ));
    }
    let text = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *bytes))
            .map_err(|_| CliError::Usage("passphrase input is not valid UTF-8".into()))?,
    );
    Ok(Zeroizing::new(
        text.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}

fn read_regular_file(path: &Path) -> Result<Vec<u8>> {
    if std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(CliError::KeyFileSymlink(path.display().to_string()));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_KEYFILE_BYTES {
        return Err(CliError::KeyFileMalformed);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(CliError::KeyFilePermissions(format!(
                "{} has mode {:04o}; expected 0600 (run `chmod 600 {}`)",
                path.display(),
                mode,
                path.display()
            )));
        }
    }
    let capacity = usize::try_from(metadata.len()).map_err(|_| CliError::KeyFileMalformed)?;
    let mut bytes = Vec::with_capacity(capacity);
    std::io::Read::by_ref(&mut file)
        .take(MAX_KEYFILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_KEYFILE_BYTES {
        return Err(CliError::KeyFileMalformed);
    }
    Ok(bytes)
}

fn secure_parent(parent: &Path) -> Result<()> {
    let existed = match std::fs::symlink_metadata(parent) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(CliError::KeyFileSymlink(parent.display().to_string()));
            }
            if !metadata.file_type().is_dir() {
                return Err(CliError::KeyFileMalformed);
            }
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(CliError::Io(error)),
    };
    if !existed {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(parent)?;
    }
    let metadata = std::fs::symlink_metadata(parent)?;
    if metadata.file_type().is_symlink() {
        return Err(CliError::KeyFileSymlink(parent.display().to_string()));
    }
    if !metadata.file_type().is_dir() {
        return Err(CliError::KeyFileMalformed);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if !existed {
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        let metadata = std::fs::symlink_metadata(parent)?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(CliError::KeyFilePermissions(format!(
                "{} has mode {:04o}; expected 0700 (run `chmod 700 {}`)",
                parent.display(),
                mode,
                parent.display()
            )));
        }
    }
    Ok(())
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    secure_parent(parent)?;
    if std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(CliError::KeyFileSymlink(path.display().to_string()));
    }
    let random = random::random_array::<16>()?;
    let mut suffix = String::with_capacity(32);
    for byte in random {
        use core::fmt::Write as _;
        write!(&mut suffix, "{byte:02x}").map_err(|_| CliError::KeyFileMalformed)?;
    }
    let name = path.file_name().ok_or(CliError::KeyFileMalformed)?;
    let temporary = parent.join(format!(".{}.{}.tmp", name.to_string_lossy(), suffix));
    let result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        #[cfg(windows)]
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        std::fs::rename(&temporary, path)?;
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_path(directory: &tempfile::TempDir, name: &str) -> PathBuf {
        // macOS temporary paths may begin with the system /var symlink.
        // Use a real ancestor so each test exercises its intended condition.
        let parent = directory.path().canonicalize().unwrap().join("private");
        std::fs::create_dir_all(&parent).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        parent.join(name)
    }

    fn write_fixture(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn a_plain_key_file_round_trips() {
        let directory = tempfile::tempdir().unwrap();
        let path = private_path(&directory, "recovery.key");
        let key = RecoveryKey::generate().unwrap();

        write(&path, &key, None).unwrap();
        assert!(!is_wrapped(&path).unwrap());
        assert_eq!(read(&path, None).unwrap().expose(), key.expose());
    }

    #[test]
    fn a_wrapped_key_file_needs_its_passphrase() {
        let directory = tempfile::tempdir().unwrap();
        let path = private_path(&directory, "recovery.key");
        let key = RecoveryKey::generate().unwrap();

        // Cheap parameters: the property under test is the wrapping, not its cost.
        let salt = [7u8; 16];
        let wrapping = passphrase_wrapping_key("correct horse", &salt, 1024, 1).unwrap();
        let file = KeyFile::Wrapped {
            salt,
            profile: KdfProfile::Desktop,
            sealed: aead::seal(
                &wrapping,
                fubix_proto::labels::RECOVERY_KEYFILE_AAD,
                key.expose(),
            )
            .unwrap()
            .into(),
        };
        write_fixture(&path, &file.to_canonical());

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
        let path = private_path(&directory, "recovery.key");
        write_fixture(&path, b"not a key file");
        assert!(matches!(read(&path, None), Err(CliError::KeyFileMalformed)));
    }

    #[test]
    fn an_unknown_kdf_profile_is_rejected_before_derivation() {
        let directory = tempfile::tempdir().unwrap();
        let path = private_path(&directory, "recovery.key");
        let mut writer = Writer::new();
        let mut outer = writer.map(2);
        outer.key(1).uint(2);
        let mut wrapped = outer.key(2).map(3);
        wrapped.key(1).bytes(&[7; 16]);
        wrapped.key(2).uint(u64::MAX);
        wrapped.key(3).bytes(&[0; 48]);
        wrapped.finish();
        outer.finish();
        write_fixture(&path, &writer.into_vec());

        assert!(matches!(
            read(&path, Some("irrelevant")),
            Err(CliError::KeyFileMalformed)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_symlink_is_never_followed() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let target = private_path(&directory, "real.key");
        let link = private_path(&directory, "recovery.key");
        write(&target, &RecoveryKey::generate().unwrap(), None).unwrap();
        symlink(&target, &link).unwrap();

        assert!(read(&link, None).is_err());
        assert!(is_wrapped(&link).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn key_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().unwrap();
        let path = private_path(&directory, "recovery.key");
        write(&path, &RecoveryKey::generate().unwrap(), None).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_wrapped_file_contains_no_recovery_key_material() {
        let directory = tempfile::tempdir().unwrap();
        let path = private_path(&directory, "recovery.key");
        let key = RecoveryKey::generate().unwrap();
        let salt = [1u8; 16];
        let wrapping = passphrase_wrapping_key("phrase", &salt, 1024, 1).unwrap();
        let file = KeyFile::Wrapped {
            salt,
            profile: KdfProfile::Desktop,
            sealed: aead::seal(
                &wrapping,
                fubix_proto::labels::RECOVERY_KEYFILE_AAD,
                key.expose(),
            )
            .unwrap()
            .into(),
        };
        write_fixture(&path, &file.to_canonical());

        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(32).any(|window| window == key.expose()));
        assert!(!String::from_utf8_lossy(&raw).contains(&recovery::encode(&key)));
    }

    #[test]
    fn an_oversized_key_file_is_rejected_before_decoding() {
        let directory = tempfile::tempdir().unwrap();
        let path = private_path(&directory, "oversized.key");
        let oversized = usize::try_from(MAX_KEYFILE_BYTES)
            .unwrap()
            .saturating_add(1);
        write_fixture(&path, &vec![0u8; oversized]);

        assert!(matches!(read(&path, None), Err(CliError::KeyFileMalformed)));
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_file_permissions_are_rejected() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let path = private_path(&directory, "shared.key");
        std::fs::write(&path, b"not relevant").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        assert!(matches!(
            read(&path, None),
            Err(CliError::KeyFilePermissions(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_shared_parent_is_refused_without_chmod() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let parent = directory.path().canonicalize().unwrap().join("shared");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = parent.join("recovery.key");

        assert!(matches!(
            write(&path, &RecoveryKey::generate().unwrap(), None),
            Err(CliError::KeyFilePermissions(_))
        ));
        assert_eq!(
            std::fs::metadata(parent).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_parent_is_never_used_for_writes() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().canonicalize().unwrap();
        let real_parent = base.join("real");
        std::fs::create_dir(&real_parent).unwrap();
        std::fs::set_permissions(&real_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let linked_parent = base.join("linked");
        symlink(&real_parent, &linked_parent).unwrap();

        assert!(matches!(
            write(
                &linked_parent.join("recovery.key"),
                &RecoveryKey::generate().unwrap(),
                None,
            ),
            Err(CliError::KeyFileSymlink(_))
        ));
        assert!(!real_parent.join("recovery.key").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_grandparent_ancestor_still_allows_private_leaf_dir() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let directory = tempfile::tempdir().unwrap();
        let real_root = directory.path().join("private-var");
        std::fs::create_dir(&real_root).unwrap();
        let linked_root = directory.path().join("var");
        symlink(&real_root, &linked_root).unwrap();

        let key_path = linked_root.join("fubix").join("recovery.key");
        let key = RecoveryKey::generate().unwrap();
        write(&key_path, &key, None).unwrap();
        assert_eq!(read(&key_path, None).unwrap().expose(), key.expose());
        let dir_mode = std::fs::metadata(real_root.join("fubix"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700);
    }
}
