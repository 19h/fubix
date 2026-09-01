//! The plaintext content model: what a Drop actually holds.
//!
//! A Drop is a small set of named files, each with a declared media kind. This
//! layer sits *inside* the revision envelope, so nothing here is ever visible to
//! the server; it exists so that the client, the CLI, and any future renderer
//! agree on one canonical representation of "the content".
//!
//! Media kinds carry a rendering policy rather than a MIME type, because §19.3
//! specifies treatment, not format: plain text becomes text nodes with local
//! highlighting, Markdown goes through a strict sanitiser with remote media
//! blocked, and anything that can execute is downloaded or confined to an
//! isolated scriptless origin that cannot reach key material.

use core::fmt;

use crate::codec::{self, Decode, Encode, Reader, Writer};

/// Largest number of files in one Drop.
pub const MAX_FILES: usize = 64;
/// Largest file-name length, in bytes.
pub const MAX_NAME_LEN: usize = 255;
/// Largest title length, in bytes.
pub const MAX_TITLE_LEN: usize = 512;
/// Largest single file body, in bytes.
pub const MAX_FILE_LEN: usize = 4 << 20;
/// Largest media-kind label, in bytes.
pub const MAX_LABEL_LEN: usize = 64;

/// How a client must treat a file's content.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum MediaKind {
    /// Text nodes only.
    PlainText,
    /// Markdown, through a strict sanitiser with remote media blocked by default.
    Markdown,
    /// Source code, with local syntax highlighting for the named language.
    Code {
        /// A short language identifier, such as `rust` or `sql`.
        language: String,
    },
    /// Opaque bytes. Downloaded, never rendered inline, always with a generic
    /// content type.
    Binary {
        /// A media type recorded for the user's benefit, never trusted.
        media_type: String,
    },
}

impl MediaKind {
    /// Whether a client may render this content inline at all.
    pub const fn is_renderable(&self) -> bool {
        matches!(self, Self::PlainText | Self::Markdown | Self::Code { .. })
    }

    /// Whether rendering requires the isolated sandbox origin of §19.1.
    ///
    /// Markdown can embed active or remote content, so it renders sanitised and
    /// with remote media blocked; anything binary is never rendered in the key
    /// origin at all.
    pub const fn requires_sandbox(&self) -> bool {
        matches!(self, Self::Markdown | Self::Binary { .. })
    }

    /// The one-line treatment from the §19.3 table.
    pub const fn handling(&self) -> &'static str {
        match self {
            Self::PlainText => "text nodes only",
            Self::Code { .. } => "text nodes only; local syntax highlighting",
            Self::Markdown => "strict sanitiser; remote media blocked by default",
            Self::Binary { .. } => "download only; generic content type",
        }
    }

    const fn tag(&self) -> u64 {
        match self {
            Self::PlainText => 1,
            Self::Markdown => 2,
            Self::Code { .. } => 3,
            Self::Binary { .. } => 4,
        }
    }
}

impl fmt::Display for MediaKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlainText => f.write_str("plain text"),
            Self::Markdown => f.write_str("markdown"),
            Self::Code { language } => f.write_str(language),
            Self::Binary { media_type } => f.write_str(media_type),
        }
    }
}

impl Encode for MediaKind {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        map.key(1).uint(self.tag());
        let value = map.key(2);
        match self {
            Self::PlainText | Self::Markdown => value.text(""),
            Self::Code { language } => value.text(language),
            Self::Binary { media_type } => value.text(media_type),
        }
        map.finish();
    }
}

impl Decode for MediaKind {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let tag = map.key(1)?.uint()?;
        let label = map.key(2)?.text_max(MAX_LABEL_LEN)?.to_owned();
        map.end()?;
        match tag {
            1 | 2 if !label.is_empty() => Err(codec::CodecError::Invalid(
                "media kind carries an unexpected label",
            )),
            1 => Ok(Self::PlainText),
            2 => Ok(Self::Markdown),
            3 => Ok(Self::Code { language: label }),
            4 => Ok(Self::Binary { media_type: label }),
            _ => Err(codec::CodecError::Invalid("unknown media kind")),
        }
    }
}

/// One named file within a Drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentFile {
    /// Display name. Never used as a filesystem path without sanitisation.
    pub name: String,
    /// How the content must be treated.
    pub kind: MediaKind,
    /// The content bytes. Text kinds hold UTF-8.
    pub content: Vec<u8>,
}

impl DocumentFile {
    /// Builds a plain-text file.
    pub fn text(name: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: MediaKind::PlainText,
            content: content.into().into_bytes(),
        }
    }

    /// The content as text, if it is valid UTF-8 and of a text kind.
    pub fn as_text(&self) -> Option<&str> {
        self.kind
            .is_renderable()
            .then(|| core::str::from_utf8(&self.content).ok())
            .flatten()
    }

    /// Size of the content in bytes.
    pub fn len(&self) -> usize {
        self.content.len()
    }

    /// Whether the file is empty.
    pub fn is_empty(&self) -> bool {
        self.content.is_empty()
    }

    /// Number of lines, for the editor status bar.
    #[expect(
        clippy::naive_bytecount,
        reason = "content is bounded by MAX_FILE_LEN; a SIMD dependency is not warranted"
    )]
    pub fn line_count(&self) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        // A newline scan over content bounded by `MAX_FILE_LEN`; a SIMD byte
        // counter would be a dependency for no measurable gain at this size.
        self.content
            .iter()
            .filter(|byte| **byte == b'\n')
            .count()
            .saturating_add(1)
    }
}

impl Encode for DocumentFile {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(3);
        map.key(1).text(&self.name);
        self.kind.encode(map.key(2));
        map.key(3).bytes(&self.content);
        map.finish();
    }
}

impl Decode for DocumentFile {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let name = map.key(1)?.text_max(MAX_NAME_LEN)?.to_owned();
        let kind = MediaKind::decode(map.key(2)?)?;
        let content = map.key(3)?.bytes_max(MAX_FILE_LEN)?.to_vec();
        map.end()?;
        Ok(Self {
            name,
            kind,
            content,
        })
    }
}

/// The full content of a Drop at one revision.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Document {
    /// Optional title, chosen locally and never seen by the server.
    pub title: Option<String>,
    /// The files, in display order.
    pub files: Vec<DocumentFile>,
}

impl Document {
    /// Builds a single-file plain-text Document.
    pub fn single(name: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            title: None,
            files: vec![DocumentFile::text(name, content)],
        }
    }

    /// Total content size across all files.
    pub fn total_len(&self) -> usize {
        self.files.iter().map(DocumentFile::len).sum()
    }

    /// Whether the Document holds no content at all.
    pub fn is_empty(&self) -> bool {
        self.files.iter().all(DocumentFile::is_empty)
    }

    /// Checks the structural limits that keep one Drop bounded (§21).
    pub fn validate(&self) -> Result<(), DocumentError> {
        if self.files.len() > MAX_FILES {
            return Err(DocumentError::TooManyFiles);
        }
        if self
            .title
            .as_ref()
            .is_some_and(|title| title.len() > MAX_TITLE_LEN)
        {
            return Err(DocumentError::TitleTooLong);
        }
        let mut names = std::collections::BTreeSet::new();
        for file in &self.files {
            if file.name.is_empty() || file.name.len() > MAX_NAME_LEN {
                return Err(DocumentError::InvalidName);
            }
            if file.content.len() > MAX_FILE_LEN {
                return Err(DocumentError::FileTooLarge);
            }
            if !names.insert(file.name.as_str()) {
                return Err(DocumentError::DuplicateName);
            }
        }
        Ok(())
    }
}

/// A change from one [`Document`] to the next.
///
/// §13.6: storing a full snapshot per revision costs `O(r * m)`. A patch plus
/// periodic checkpoints costs `O(m0 + sum of patches + checkpoints)`, which for
/// the ordinary case — a Drop of several files where one is edited — is a large
/// constant-factor saving.
///
/// The granularity is deliberately the *file*, not the line. A byte-level diff
/// would save more, and would introduce an algorithm whose output must be
/// byte-identical across implementations for the revision hash to agree. A
/// file-level patch has one obvious canonical form, applies in one pass, and
/// cannot silently produce a different document on a different client.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DocumentPatch {
    /// The new title, when it changed. `None` means the title is unchanged.
    pub title: Option<Option<String>>,
    /// Files added or replaced, in canonical name order.
    pub upserts: Vec<DocumentFile>,
    /// Names of files removed, in canonical order.
    pub removals: Vec<String>,
}

impl DocumentPatch {
    /// The patch that turns `base` into `next`.
    pub fn between(base: &Document, next: &Document) -> Self {
        let title = (base.title != next.title).then(|| next.title.clone());
        let mut upserts: Vec<DocumentFile> = next
            .files
            .iter()
            .filter(|file| !base.files.iter().any(|existing| existing == *file))
            .cloned()
            .collect();
        upserts.sort_by(|left, right| left.name.cmp(&right.name));

        let mut removals: Vec<String> = base
            .files
            .iter()
            .filter(|file| !next.files.iter().any(|kept| kept.name == file.name))
            .map(|file| file.name.clone())
            .collect();
        removals.sort_unstable();

        Self {
            title,
            upserts,
            removals,
        }
    }

    /// Whether the patch changes nothing.
    pub fn is_empty(&self) -> bool {
        self.title.is_none() && self.upserts.is_empty() && self.removals.is_empty()
    }

    /// Applies the patch to `base`.
    ///
    /// Deterministic by construction: removals first, then in-place replacement
    /// of files that already exist, then appends in the patch's canonical order.
    /// Two clients applying the same patch to the same base produce the same
    /// bytes, which is what lets the result be hashed and compared.
    pub fn apply(&self, base: &Document) -> Result<Document, DocumentError> {
        let mut files: Vec<DocumentFile> = base
            .files
            .iter()
            .filter(|file| !self.removals.contains(&file.name))
            .cloned()
            .collect();
        for upsert in &self.upserts {
            match files.iter_mut().find(|file| file.name == upsert.name) {
                Some(existing) => existing.clone_from(upsert),
                None => files.push(upsert.clone()),
            }
        }
        let document = Document {
            title: self.title.clone().unwrap_or_else(|| base.title.clone()),
            files,
        };
        document.validate()?;
        Ok(document)
    }

    /// A rough size, for deciding when a checkpoint is cheaper than another patch.
    pub fn weight(&self) -> usize {
        self.upserts
            .iter()
            .map(|file| file.len().saturating_add(file.name.len()))
            .sum::<usize>()
            + self.removals.iter().map(String::len).sum::<usize>()
    }
}

impl Encode for DocumentPatch {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(3);
        {
            // A three-way tag rather than a nullable value, because "unchanged",
            // "cleared", and "set to this" are three distinct intents and
            // collapsing any two of them would silently lose one.
            let mut inner = map.key(1).map(2);
            let (tag, text) = match &self.title {
                None => (0u64, ""),
                Some(None) => (1, ""),
                Some(Some(title)) => (2, title.as_str()),
            };
            inner.key(1).uint(tag);
            inner.key(2).text(text);
            inner.finish();
        }
        {
            let mut list = map.key(2).array(self.upserts.len());
            for file in &self.upserts {
                file.encode(list.item());
            }
            list.finish();
        }
        {
            let mut list = map.key(3).array(self.removals.len());
            for name in &self.removals {
                list.item().text(name);
            }
            list.finish();
        }
        map.finish();
    }
}

impl Decode for DocumentPatch {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let title = {
            let mut inner = map.key(1)?.map()?;
            let tag = inner.key(1)?.uint()?;
            let text = inner.key(2)?.text_max(MAX_TITLE_LEN)?.to_owned();
            inner.end()?;
            match (tag, text.is_empty()) {
                (0, true) => None,
                (1, true) => Some(None),
                (2, _) => Some(Some(text)),
                _ => return Err(codec::CodecError::Invalid("malformed patch title marker")),
            }
        };
        let upserts = map
            .key(2)?
            .array(MAX_FILES)?
            .collect(DocumentFile::decode)?;
        let removals = map
            .key(3)?
            .array(MAX_FILES)?
            .collect(|item| item.text_max(MAX_NAME_LEN).map(str::to_owned))?;
        map.end()?;
        if upserts.windows(2).any(|pair| pair[0].name >= pair[1].name) {
            return Err(codec::CodecError::Invalid(
                "patch upserts must be a strictly ascending set",
            ));
        }
        if removals.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(codec::CodecError::Invalid(
                "patch removals must be a strictly ascending set",
            ));
        }
        Ok(Self {
            title,
            upserts,
            removals,
        })
    }
}

/// A Document violates a structural limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DocumentError {
    /// More than [`MAX_FILES`] files.
    #[error("a Drop may contain at most {MAX_FILES} files")]
    TooManyFiles,
    /// A file name is empty or too long.
    #[error("file names must be between 1 and {MAX_NAME_LEN} bytes")]
    InvalidName,
    /// Two files share a name.
    #[error("file names must be unique within a Drop")]
    DuplicateName,
    /// A file exceeds [`MAX_FILE_LEN`].
    #[error("a file may be at most {MAX_FILE_LEN} bytes")]
    FileTooLarge,
    /// The title exceeds [`MAX_TITLE_LEN`].
    #[error("a title may be at most {MAX_TITLE_LEN} bytes")]
    TitleTooLong,
}

impl Encode for Document {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        match &self.title {
            None => map.key(1).null(),
            Some(title) => map.key(1).text(title),
        }
        let mut list = map.key(2).array(self.files.len());
        for file in &self.files {
            file.encode(list.item());
        }
        list.finish();
        map.finish();
    }
}

impl Decode for Document {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let title = map
            .key(1)?
            .option(|reader| reader.text_max(MAX_TITLE_LEN).map(str::to_owned))?;
        let files = map
            .key(2)?
            .array(MAX_FILES)?
            .collect(DocumentFile::decode)?;
        map.end()?;
        let document = Self { title, files };
        document
            .validate()
            .map_err(|_| codec::CodecError::Invalid("document violates a structural limit"))?;
        Ok(document)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents_round_trip() {
        let document = Document {
            title: Some("release notes".into()),
            files: vec![
                DocumentFile::text("notes.md", "# heading\n\ntext"),
                DocumentFile {
                    name: "main.rs".into(),
                    kind: MediaKind::Code {
                        language: "rust".into(),
                    },
                    content: b"fn main() {}".to_vec(),
                },
            ],
        };
        assert_eq!(
            Document::from_canonical(&document.to_canonical()).unwrap(),
            document
        );
    }

    #[test]
    fn an_untitled_document_round_trips() {
        let document = Document::single("paste.txt", "asdasd");
        assert_eq!(
            Document::from_canonical(&document.to_canonical()).unwrap(),
            document
        );
        assert_eq!(document.total_len(), 6);
        assert_eq!(document.files[0].line_count(), 1);
    }

    #[test]
    fn media_kinds_round_trip_and_declare_their_handling() {
        for kind in [
            MediaKind::PlainText,
            MediaKind::Markdown,
            MediaKind::Code {
                language: "sql".into(),
            },
            MediaKind::Binary {
                media_type: "application/pdf".into(),
            },
        ] {
            assert_eq!(
                MediaKind::from_canonical(&kind.to_canonical()).unwrap(),
                kind
            );
            assert!(!kind.handling().is_empty());
        }
        assert!(MediaKind::PlainText.is_renderable());
        assert!(!MediaKind::PlainText.requires_sandbox());
        assert!(MediaKind::Markdown.requires_sandbox());
        assert!(
            !MediaKind::Binary {
                media_type: String::new()
            }
            .is_renderable()
        );
    }

    #[test]
    fn structural_limits_are_enforced_on_decode_not_only_on_construction() {
        let document = Document {
            title: None,
            files: (0..=MAX_FILES)
                .map(|i| DocumentFile::text(format!("f{i}"), "x"))
                .collect(),
        };
        assert_eq!(document.validate(), Err(DocumentError::TooManyFiles));
        assert!(Document::from_canonical(&document.to_canonical()).is_err());

        let duplicate = Document {
            title: None,
            files: vec![DocumentFile::text("a", "1"), DocumentFile::text("a", "2")],
        };
        assert_eq!(duplicate.validate(), Err(DocumentError::DuplicateName));
        assert!(Document::from_canonical(&duplicate.to_canonical()).is_err());

        let unnamed = Document {
            title: None,
            files: vec![DocumentFile::text("", "x")],
        };
        assert_eq!(unnamed.validate(), Err(DocumentError::InvalidName));
    }

    #[test]
    fn a_media_kind_label_on_a_labelless_variant_is_rejected() {
        let mut writer = Writer::new();
        let mut map = writer.map(2);
        map.key(1).uint(1); // PlainText
        map.key(2).text("rust");
        map.finish();
        assert!(MediaKind::from_canonical(&writer.into_vec()).is_err());
    }

    #[test]
    fn text_extraction_refuses_binary_and_invalid_utf8() {
        let binary = DocumentFile {
            name: "blob".into(),
            kind: MediaKind::Binary {
                media_type: "application/octet-stream".into(),
            },
            content: b"text".to_vec(),
        };
        assert_eq!(binary.as_text(), None);

        let invalid = DocumentFile {
            name: "broken.txt".into(),
            kind: MediaKind::PlainText,
            content: vec![0xFF, 0xFE],
        };
        assert_eq!(invalid.as_text(), None);
    }

    #[test]
    fn patches_round_trip_and_reproduce_the_target_document() {
        let base = Document {
            title: Some("before".into()),
            files: vec![
                DocumentFile::text("a.txt", "alpha"),
                DocumentFile::text("b.txt", "beta"),
                DocumentFile::text("c.txt", "gamma"),
            ],
        };
        let next = Document {
            title: Some("after".into()),
            files: vec![
                DocumentFile::text("a.txt", "alpha"),
                DocumentFile::text("b.txt", "BETA"),
                DocumentFile::text("d.txt", "delta"),
            ],
        };

        let patch = DocumentPatch::between(&base, &next);
        assert_eq!(patch.apply(&base).unwrap().files.len(), next.files.len());
        assert_eq!(
            DocumentPatch::from_canonical(&patch.to_canonical()).unwrap(),
            patch
        );

        let applied = patch.apply(&base).unwrap();
        assert_eq!(applied.title, next.title);
        for file in &next.files {
            assert!(applied.files.contains(file), "missing {}", file.name);
        }
        assert!(!applied.files.iter().any(|file| file.name == "c.txt"));
    }

    #[test]
    fn a_patch_only_carries_what_changed() {
        let base = Document {
            title: None,
            files: vec![
                DocumentFile::text("big.txt", "x".repeat(10_000)),
                DocumentFile::text("small.txt", "one"),
            ],
        };
        let mut next = base.clone();
        next.files[1] = DocumentFile::text("small.txt", "two");

        let patch = DocumentPatch::between(&base, &next);
        assert_eq!(patch.upserts.len(), 1);
        assert!(patch.removals.is_empty());
        assert!(patch.title.is_none());
        assert!(
            patch.weight() < base.total_len() / 100,
            "editing a small file must not carry the large one"
        );
        assert_eq!(patch.apply(&base).unwrap(), next);
    }

    #[test]
    fn the_three_title_intents_are_distinguishable() {
        let titled = Document {
            title: Some("t".into()),
            files: Vec::new(),
        };
        let untitled = Document {
            title: None,
            files: Vec::new(),
        };

        let unchanged = DocumentPatch::between(&titled, &titled);
        assert_eq!(unchanged.title, None);
        assert!(unchanged.is_empty());

        let cleared = DocumentPatch::between(&titled, &untitled);
        assert_eq!(cleared.title, Some(None));
        assert_eq!(cleared.apply(&titled).unwrap().title, None);

        let set = DocumentPatch::between(&untitled, &titled);
        assert_eq!(set.title, Some(Some("t".into())));
        assert_eq!(set.apply(&untitled).unwrap().title, Some("t".into()));

        for patch in [unchanged, cleared, set] {
            assert_eq!(
                DocumentPatch::from_canonical(&patch.to_canonical()).unwrap(),
                patch
            );
        }
    }

    #[test]
    fn a_non_canonical_patch_is_rejected_on_decode() {
        let patch = DocumentPatch {
            title: None,
            upserts: vec![DocumentFile::text("b", "1"), DocumentFile::text("a", "2")],
            removals: Vec::new(),
        };
        assert!(DocumentPatch::from_canonical(&patch.to_canonical()).is_err());

        let patch = DocumentPatch {
            title: None,
            upserts: Vec::new(),
            removals: vec!["z".into(), "a".into()],
        };
        assert!(DocumentPatch::from_canonical(&patch.to_canonical()).is_err());
    }

    #[test]
    fn line_counting_matches_the_editor_status_bar() {
        assert_eq!(DocumentFile::text("a", "").line_count(), 0);
        assert_eq!(DocumentFile::text("a", "one").line_count(), 1);
        assert_eq!(DocumentFile::text("a", "one\ntwo").line_count(), 2);
        assert_eq!(DocumentFile::text("a", "one\n").line_count(), 2);
    }
}
