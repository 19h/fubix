//! The WebAssembly boundary.
//!
//! Together with `random.rs`, this module owns the only `unsafe` in the
//! workspace: moving bytes across the WebAssembly linear-memory boundary and
//! exporting C-ABI symbols. Everything above it is safe Rust.
//!
//! # Conventions
//!
//! * The host checks [`fubix_abi_version`] immediately after instantiation.
//! * The host allocates input buffers with [`fubix_alloc`] and frees them with
//!   [`fubix_free`], which wipes the allocation with `zeroize` before release.
//! * Every function that returns data returns a pointer to a buffer laid out as
//!   `[u32 little-endian length][payload]`. The host reads the length, copies the
//!   payload, and frees `4 + length` bytes.
//! * Handles are opaque non-zero `u32` values. Zero means failure, and the reason
//!   is available from [`fubix_take_error`].
//! * Nothing panics across the boundary. A WebAssembly panic aborts the module
//!   and takes every key in memory with it, so every fallible path returns a
//!   handle of zero or an error buffer instead.

use std::cell::RefCell;
use std::collections::BTreeMap;

use fubix_client::ClientError;
use fubix_proto::objects::{AttributionMode, Document, DocumentFile, MediaKind};
use fubix_proto::time::{Duration, Timestamp};
use zeroize::{Zeroize, Zeroizing};

use crate::driver::Step;
use crate::engine::{Engine, EngineOperation, render_error};
use crate::json::Json;

/// Current binary ABI version exported to the host shell/worker.
pub const ABI_VERSION: u32 = 1;

thread_local! {
    static ENGINES: RefCell<Table<Engine>> = RefCell::new(Table::new());
    static OPERATIONS: RefCell<Table<EngineOperation>> = RefCell::new(Table::new());
    static DOCUMENTS: RefCell<Table<Document>> = RefCell::new(Table::new());
    static LAST_ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// A handle table. Handles start at one so that zero can mean failure.
#[derive(Debug)]
struct Table<T> {
    next: u32,
    items: BTreeMap<u32, T>,
}

impl<T> Table<T> {
    fn new() -> Self {
        Self {
            next: 1,
            items: BTreeMap::new(),
        }
    }

    fn insert(&mut self, value: T) -> u32 {
        loop {
            let handle = self.next;
            self.next = self.next.wrapping_add(1).max(1);
            if let std::collections::btree_map::Entry::Vacant(slot) = self.items.entry(handle) {
                slot.insert(value);
                return handle;
            }
        }
    }

    fn get_mut(&mut self, handle: u32) -> Option<&mut T> {
        self.items.get_mut(&handle)
    }

    fn remove(&mut self, handle: u32) -> Option<T> {
        self.items.remove(&handle)
    }
}

fn set_error(message: impl Into<String>) {
    LAST_ERROR.with_borrow_mut(|slot| *slot = Some(message.into()));
}

// ---------------------------------------------------------------------------
// Memory & versioning
// ---------------------------------------------------------------------------

/// Largest buffer this module will allocate or accept, matching the protocol's
/// own object limit plus framing.
const MAX_BUFFER: usize = 8 << 20;

/// Returns the binary ABI version so the host can fail closed on mismatch.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_abi_version() -> u32 {
    ABI_VERSION
}

/// The layout every buffer this module hands out is allocated with.
///
/// Byte-aligned and exactly `len` bytes, so that the corresponding `dealloc` is
/// unambiguous.
fn layout_for(len: usize) -> Option<std::alloc::Layout> {
    (len > 0 && len <= MAX_BUFFER)
        .then(|| std::alloc::Layout::from_size_align(len, 1).ok())
        .flatten()
}

/// Allocates `len` bytes for the host to write into.
///
/// Returns null when the length is unreasonable, which the host treats as
/// out-of-memory rather than proceeding with a dangling pointer.
#[expect(unsafe_code, reason = "WebAssembly linear-memory allocator export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_alloc(len: usize) -> *mut u8 {
    let Some(layout) = layout_for(len) else {
        return core::ptr::null_mut();
    };
    // SAFETY: the layout has a non-zero size, which is `alloc`'s only precondition.
    unsafe { std::alloc::alloc(layout) }
}

/// Wipes and frees a buffer previously returned by this module.
///
/// # Safety
///
/// `pointer` must be a buffer returned by [`fubix_alloc`] or by a function of
/// this module that returns data, `len` must be the length that buffer was
/// created with, and the buffer must not have been freed already.
#[expect(
    unsafe_code,
    reason = "WebAssembly linear-memory deallocator with volatile wipe"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_free(pointer: *mut u8, len: usize) {
    let Some(layout) = layout_for(len) else {
        return;
    };
    if pointer.is_null() {
        return;
    }
    // SAFETY: the caller guarantees `pointer` came from this module's allocator
    // with exactly `layout`, is writable for `layout.size()` bytes, and has not
    // been freed. Volatile zeroization runs before release so secrets carried
    // across the ABI boundary do not linger in the heap freelist.
    unsafe {
        let slice = core::slice::from_raw_parts_mut(pointer, layout.size());
        slice.zeroize();
        std::alloc::dealloc(pointer, layout);
    }
}

/// Borrows a host-provided buffer.
///
/// # Safety
///
/// `pointer` must address `len` initialised bytes that stay valid for the
/// duration of the call.
#[expect(unsafe_code, reason = "read host-provided bytes across linear memory")]
unsafe fn input<'a>(pointer: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if pointer.is_null() || len > MAX_BUFFER {
        return None;
    }
    // SAFETY: the caller guarantees the range is initialised and live. The
    // returned slice is used only within the calling function and never stored.
    Some(unsafe { core::slice::from_raw_parts(pointer, len) })
}

/// Borrows a host-provided UTF-8 string.
///
/// # Safety
///
/// As [`input`].
#[expect(unsafe_code, reason = "read host-provided UTF-8 across linear memory")]
unsafe fn input_str<'a>(pointer: *const u8, len: usize) -> Option<&'a str> {
    // SAFETY: delegated to the caller's obligation on `input`.
    core::str::from_utf8(unsafe { input(pointer, len) }?).ok()
}

/// Hands a payload to the host as `[u32 length][payload]`.
#[expect(
    unsafe_code,
    reason = "allocate and copy length-prefixed return buffer"
)]
fn into_buffer(payload: &[u8]) -> *mut u8 {
    let Ok(len) = u32::try_from(payload.len()) else {
        return core::ptr::null_mut();
    };
    let total = payload.len().saturating_add(4);
    let Some(layout) = layout_for(total) else {
        return core::ptr::null_mut();
    };
    // SAFETY: the layout has a non-zero size.
    let pointer = unsafe { std::alloc::alloc(layout) };
    if pointer.is_null() {
        return pointer;
    }
    // SAFETY: `pointer` addresses `total` writable bytes, and the two copies
    // together write exactly `4 + payload.len() == total` of them without
    // overlapping the source, which lives elsewhere.
    unsafe {
        core::ptr::copy_nonoverlapping(len.to_le_bytes().as_ptr(), pointer, 4);
        core::ptr::copy_nonoverlapping(payload.as_ptr(), pointer.add(4), payload.len());
    }
    pointer
}

fn into_json(text: &str) -> *mut u8 {
    into_buffer(text.as_bytes())
}

/// Returns the last error message, or null if there is none.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_take_error() -> *mut u8 {
    let message = LAST_ERROR.with_borrow_mut(Option::take);
    message.map_or_else(core::ptr::null_mut, |text| into_json(&text))
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

/// Creates an engine for an origin.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host UTF-8")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_engine_new(
    origin: *const u8,
    origin_len: usize,
    now_secs: u64,
) -> u32 {
    // SAFETY: delegated to this function's own safety contract.
    let Some(origin) = (unsafe { input_str(origin, origin_len) }) else {
        set_error("the origin is not valid UTF-8");
        return 0;
    };
    let engine = Engine::new(origin, Timestamp::from_secs(now_secs));
    ENGINES.with_borrow_mut(|table| table.insert(engine))
}

/// Releases an engine and everything it holds.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_engine_free(engine: u32) {
    ENGINES.with_borrow_mut(|table| drop(table.remove(engine)));
}

/// Updates the engine's clock.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_engine_set_time(engine: u32, now_secs: u64) {
    ENGINES.with_borrow_mut(|table| {
        if let Some(engine) = table.get_mut(engine) {
            engine.set_time(Timestamp::from_secs(now_secs));
        }
    });
}

/// Generates a Recovery Key. Returns it in its checksummed text form.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_identity_generate(engine: u32) -> *mut u8 {
    with_engine(engine, |engine| match engine.generate_identity() {
        Ok(text) => {
            let text = Zeroizing::new(text);
            let encoded = Zeroizing::new(crate::json::string(&text));
            into_json(&encoded)
        }
        Err(error) => into_json(&render_error(&error)),
    })
}

/// Adopts an existing Recovery Key.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host UTF-8")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_identity_import(
    engine: u32,
    text: *const u8,
    len: usize,
) -> *mut u8 {
    // SAFETY: delegated to this function's own safety contract.
    let Some(text) = (unsafe { input_str(text, len) }) else {
        return into_json(&render_error(&ClientError::Verification(
            "that is not valid UTF-8".into(),
        )));
    };
    with_engine(engine, |engine| match engine.import_identity(text) {
        Ok(()) => into_json(&engine.identity_json()),
        Err(error) => into_json(&render_error(&error)),
    })
}

/// Validates an existing Recovery Key against any already-stored sealed Shelf
/// and pending journals before adopting it. Leaves the engine untouched if
/// decryption fails.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call. Zero-length slices may
/// pass null.
#[expect(
    unsafe_code,
    reason = "WebAssembly C-ABI export reading host UTF-8 and optional sealed buffers"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_identity_import_checked(
    engine: u32,
    text: *const u8,
    text_len: usize,
    shelf: *const u8,
    shelf_len: usize,
    mutations: *const u8,
    mutations_len: usize,
    destructive: *const u8,
    destructive_len: usize,
) -> *mut u8 {
    // SAFETY: delegated to this function's own safety contract.
    let (Some(text), Some(shelf), Some(mutations), Some(destructive)) = (unsafe {
        (
            input_str(text, text_len),
            input(shelf, shelf_len),
            input(mutations, mutations_len),
            input(destructive, destructive_len),
        )
    }) else {
        return into_json(&render_error(&ClientError::Verification(
            "invalid Recovery Key or sealed buffer input".into(),
        )));
    };
    let shelf_opt = (!shelf.is_empty()).then_some(shelf);
    let mutations_opt = (!mutations.is_empty()).then_some(mutations);
    let destructive_opt = (!destructive.is_empty()).then_some(destructive);
    with_engine(engine, |engine| {
        match engine.import_identity_checked(text, shelf_opt, mutations_opt, destructive_opt) {
            Ok(()) => into_json(&engine.identity_json()),
            Err(error) => into_json(&render_error(&error)),
        }
    })
}

/// Forgets the Recovery Key held in memory.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_identity_forget(engine: u32) -> *mut u8 {
    with_engine(engine, |engine| {
        engine.forget_identity();
        into_json(&engine.identity_json())
    })
}

/// The identity panel.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_identity_json(engine: u32) -> *mut u8 {
    with_engine(engine, |engine| into_json(&engine.identity_json()))
}

/// The Recovery Key in grouped text form, for the reveal gate.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_identity_reveal(engine: u32) -> *mut u8 {
    with_engine(engine, |engine| {
        engine
            .recovery_text()
            .map_or_else(core::ptr::null_mut, |text| {
                let text = Zeroizing::new(text);
                let encoded = Zeroizing::new(crate::json::string(&text));
                into_json(&encoded)
            })
    })
}

/// The Shelf listing.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_shelf_json(engine: u32) -> *mut u8 {
    with_engine(engine, |engine| into_json(&engine.shelf_json()))
}

/// Clears in-memory durable state before a fenced IndexedDB reload.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_persistent_state_reset(engine: u32) -> u32 {
    ENGINES.with_borrow_mut(|engines| {
        engines.get_mut(engine).map_or(0, |engine| {
            engine.reset_persistent_state();
            1
        })
    })
}

/// The sealed Shelf, for the host to persist.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_shelf_export(engine: u32) -> *mut u8 {
    with_engine(engine, |engine| {
        engine
            .export_shelf()
            .map_or_else(core::ptr::null_mut, |bytes| into_buffer(&bytes))
    })
}

/// Restores a sealed Shelf.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host bytes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_shelf_import(engine: u32, bytes: *const u8, len: usize) -> *mut u8 {
    // SAFETY: delegated to this function's own safety contract.
    let Some(bytes) = (unsafe { input(bytes, len) }) else {
        return into_json(&render_error(&ClientError::ShelfCorrupt));
    };
    with_engine(engine, |engine| match engine.import_shelf(bytes) {
        Ok(()) => into_json(&engine.shelf_json()),
        Err(error) => into_json(&render_error(&error)),
    })
}

/// Merges an exported sealed Shelf backup without downgrading existing local
/// checkpoints or annotations.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host bytes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_shelf_import_backup(
    engine: u32,
    bytes: *const u8,
    len: usize,
) -> *mut u8 {
    // SAFETY: delegated to this function's own safety contract.
    let Some(bytes) = (unsafe { input(bytes, len) }) else {
        return into_json(&render_error(&ClientError::ShelfCorrupt));
    };
    with_engine(engine, |engine| match engine.merge_shelf_backup(bytes) {
        Ok(()) => into_json(&engine.shelf_json()),
        Err(error) => into_json(&render_error(&error)),
    })
}

/// Returns the raw bytes of file `index` in the most recently opened or created
/// Drop, enabling lossless binary and large-file downloads without JSON bloat.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_drop_file_bytes(engine: u32, index: u32) -> *mut u8 {
    with_engine(engine, |engine| {
        let Ok(index) = usize::try_from(index) else {
            return core::ptr::null_mut();
        };
        engine
            .drop_file_bytes(index)
            .map_or_else(core::ptr::null_mut, into_buffer)
    })
}

/// Restores the encrypted exact-successor journal after a browser crash.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host bytes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_mutations_import(
    engine: u32,
    bytes: *const u8,
    len: usize,
) -> *mut u8 {
    // SAFETY: delegated to this function's own safety contract.
    let Some(bytes) = (unsafe { input(bytes, len) }) else {
        return into_json(&render_error(&ClientError::ShelfCorrupt));
    };
    with_engine(engine, |engine| {
        match engine.import_pending_mutations(bytes) {
            Ok(()) => into_json("{\"state\":\"ok\"}"),
            Err(error) => into_json(&render_error(&error)),
        }
    })
}

/// Restores encrypted exact purge/delete journals after a browser crash.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes
/// and remain valid for this call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host bytes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_destructive_import(
    engine: u32,
    bytes: *const u8,
    len: usize,
) -> *mut u8 {
    // SAFETY: delegated to this function's own safety contract.
    let Some(bytes) = (unsafe { input(bytes, len) }) else {
        return into_json(&render_error(&ClientError::ShelfCorrupt));
    };
    with_engine(engine, |engine| {
        match engine.import_pending_destructive(bytes) {
            Ok(()) => into_json("{\"state\":\"ok\"}"),
            Err(error) => into_json(&render_error(&error)),
        }
    })
}

/// A link's authority and Sigil, without contacting the service.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host UTF-8")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_capability_json(
    engine: u32,
    link: *const u8,
    len: usize,
) -> *mut u8 {
    // SAFETY: delegated to this function's own safety contract.
    let Some(link) = (unsafe { input_str(link, len) }) else {
        return into_json(&render_error(&ClientError::Verification(
            "that is not valid UTF-8".into(),
        )));
    };
    with_engine(engine, |engine| match engine.capability_json(link) {
        Ok(json) => into_json(&json),
        Err(error) => into_json(&render_error(&error)),
    })
}

/// The statement a browser client must always show.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_honesty_statement() -> *mut u8 {
    into_json(&crate::json::string(Engine::honesty_statement()))
}

fn with_engine(handle: u32, action: impl FnOnce(&mut Engine) -> *mut u8) -> *mut u8 {
    ENGINES.with_borrow_mut(|table| {
        if let Some(engine) = table.get_mut(handle) {
            action(engine)
        } else {
            set_error("no such engine");
            core::ptr::null_mut()
        }
    })
}

// ---------------------------------------------------------------------------
// Documents
// ---------------------------------------------------------------------------

/// Starts building a document.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_doc_new() -> u32 {
    DOCUMENTS.with_borrow_mut(|table| table.insert(Document::default()))
}

/// Sets a document's title.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host UTF-8")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_doc_title(doc: u32, title: *const u8, len: usize) -> u32 {
    // SAFETY: delegated to this function's own safety contract.
    let Some(title) = (unsafe { input_str(title, len) }) else {
        return 0;
    };
    DOCUMENTS.with_borrow_mut(|table| {
        table.get_mut(doc).map_or(0, |document| {
            document.title = (!title.is_empty()).then(|| title.to_owned());
            1
        })
    })
}

/// Appends a file.
///
/// `kind` is `0` plain text, `1` Markdown, `2` source code, `3` opaque bytes.
/// Codes `2` and `3` take a label; the others must not.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host bytes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_doc_file(
    doc: u32,
    name: *const u8,
    name_len: usize,
    kind: u32,
    label: *const u8,
    label_len: usize,
    content: *const u8,
    content_len: usize,
) -> u32 {
    // SAFETY: delegated to this function's own safety contract.
    let (Some(name), Some(label), Some(content)) = (unsafe {
        (
            input_str(name, name_len),
            input_str(label, label_len),
            input(content, content_len),
        )
    }) else {
        return 0;
    };
    let kind = match kind {
        0 => MediaKind::PlainText,
        1 => MediaKind::Markdown,
        2 => MediaKind::Code {
            language: label.to_owned(),
        },
        3 => MediaKind::Binary {
            media_type: label.to_owned(),
        },
        _ => return 0,
    };
    DOCUMENTS.with_borrow_mut(|table| {
        table.get_mut(doc).map_or(0, |document| {
            document.files.push(DocumentFile {
                name: name.to_owned(),
                kind,
                content: content.to_vec(),
            });
            1
        })
    })
}

/// Discards a document under construction.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_doc_free(doc: u32) {
    DOCUMENTS.with_borrow_mut(|table| drop(table.remove(doc)));
}

fn take_document(doc: u32) -> Option<Document> {
    DOCUMENTS.with_borrow_mut(|table| table.remove(doc))
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn start(
    engine: u32,
    build: impl FnOnce(&mut Engine) -> Result<EngineOperation, ClientError>,
) -> u32 {
    let built = ENGINES.with_borrow_mut(|table| match table.get_mut(engine) {
        Some(engine) => build(engine),
        None => Err(ClientError::Verification("no such engine".into())),
    });
    match built {
        Ok(operation) => OPERATIONS.with_borrow_mut(|table| table.insert(operation)),
        Err(error) => {
            set_error(error.to_string());
            0
        }
    }
}

/// Starts creating a Drop from a built document.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_op_create(engine: u32, doc: u32, ttl_secs: u64, attribution: u32) -> u32 {
    let Some(document) = take_document(doc) else {
        set_error("no such document");
        return 0;
    };
    let attribution = match attribution {
        0 => AttributionMode::Audit,
        1 => AttributionMode::GroupAmbiguous,
        2 => AttributionMode::Unattributed,
        _ => {
            set_error("unknown attribution mode");
            return 0;
        }
    };
    start(engine, move |engine| {
        engine.create(document, Duration::from_secs(ttl_secs), attribution)
    })
}

/// Starts opening a Drop from a link.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host UTF-8")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_op_open(engine: u32, link: *const u8, len: usize) -> u32 {
    // SAFETY: delegated to this function's own safety contract.
    let Some(link) = (unsafe { input_str(link, len) }) else {
        set_error("the link is not valid UTF-8");
        return 0;
    };
    start(engine, |engine| engine.open(link))
}

/// Sets two locally pinned Ed25519 witness public keys.
///
/// # Safety
/// The pointer must address the stated number of readable bytes.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading pinned keys")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_set_witnesses(engine: u32, keys: *const u8, len: usize) -> u32 {
    // SAFETY: the caller supplies the input slice under the export contract.
    let Some(keys) = (unsafe { input(keys, len) }) else {
        return 0;
    };
    ENGINES.with_borrow_mut(|engines| {
        u32::from(
            engines
                .get_mut(engine)
                .is_some_and(|engine| engine.set_witnesses(keys).is_ok()),
        )
    })
}

/// Begins witnessing the current Drop.
///
/// # Safety
/// The link must be readable for the stated length.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host UTF-8")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_op_witness(engine: u32, link: *const u8, len: usize) -> u32 {
    // SAFETY: the caller supplies the input slice under the export contract.
    let Some(link) = (unsafe { input_str(link, len) }) else {
        return 0;
    };
    start(engine, |engine| engine.sync_witnesses(link))
}

/// Starts appending a revision.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host UTF-8")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_op_edit(engine: u32, link: *const u8, len: usize, doc: u32) -> u32 {
    // SAFETY: delegated to this function's own safety contract.
    let (Some(link), Some(document)) = (unsafe { input_str(link, len) }, take_document(doc)) else {
        set_error("the link is not valid UTF-8, or there is no such document");
        return 0;
    };
    start(engine, move |engine| engine.edit(link, document))
}

/// Starts verification and installation of a countersigned Grant token.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host UTF-8")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_op_grant_install(
    engine: u32,
    link: *const u8,
    link_len: usize,
    token: *const u8,
    token_len: usize,
) -> u32 {
    // SAFETY: delegated to this function's own safety contract.
    let (Some(link), Some(token)) =
        (unsafe { (input_str(link, link_len), input_str(token, token_len)) })
    else {
        set_error("the link or Grant token is not valid UTF-8");
        return 0;
    };
    start(engine, |engine| engine.install_grant(link, token))
}

/// Starts atomic full-history compaction, retaining the current document.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host UTF-8")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_op_compact_history(engine: u32, link: *const u8, len: usize) -> u32 {
    // SAFETY: delegated to this function's own safety contract.
    let Some(link) = (unsafe { input_str(link, len) }) else {
        set_error("the link is not valid UTF-8");
        return 0;
    };
    start(engine, |engine| engine.compact_history(link))
}

/// Starts removing a Drop from the service.
///
/// # Safety
///
/// Every pointer argument must address the stated number of initialised bytes,
/// which must remain valid for the duration of the call.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export reading host UTF-8")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_op_remove(engine: u32, link: *const u8, len: usize) -> u32 {
    // SAFETY: delegated to this function's own safety contract.
    let Some(link) = (unsafe { input_str(link, len) }) else {
        set_error("the link is not valid UTF-8");
        return 0;
    };
    start(engine, |engine| engine.remove(link))
}

/// Starts rebuilding the Shelf from the Recovery Key.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_op_recover(engine: u32) -> u32 {
    start(engine, |engine| engine.recover_shelf())
}

/// Starts publishing changed catalog slots.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_op_publish(engine: u32) -> u32 {
    start(engine, |engine| engine.publish_shelf())
}

/// Response statuses the host may report.
mod status {
    /// A response body is supplied.
    pub(super) const OK: u32 = 1;
    /// The service could not be reached.
    pub(super) const UNREACHABLE: u32 = 2;
}

/// Answers one outstanding request.
///
/// `response_status` is `status::OK` with a body, `status::UNREACHABLE` when
/// the service could not be reached, or an HTTP status code.
///
/// # Safety
///
/// `body` must address `body_len` initialised bytes that remain valid for the
/// duration of the call.
#[expect(
    unsafe_code,
    reason = "WebAssembly C-ABI export reading response bytes"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fubix_op_respond(
    operation: u32,
    id: u32,
    response_status: u32,
    body: *const u8,
    body_len: usize,
) -> u32 {
    let response = match response_status {
        // SAFETY: delegated to this function's own safety contract.
        status::OK => match unsafe { input(body, body_len) } {
            Some(bytes) => Ok(bytes.to_vec()),
            None => Err(fubix_client::TransportError::Malformed),
        },
        status::UNREACHABLE => Err(fubix_client::TransportError::Unreachable(
            "the service could not be reached".into(),
        )),
        other => Err(fubix_client::TransportError::Status(
            u16::try_from(other).unwrap_or(u16::MAX),
        )),
    };
    OPERATIONS.with_borrow_mut(|table| {
        table.get_mut(operation).map_or(0, |operation| {
            operation.respond(id, response);
            1
        })
    })
}

/// Advances an operation.
///
/// Returns one of:
///
/// * `{"state":"requests","requests":[{"id":…,"path":…,"body":…}]}` — perform
///   them, answer each with [`fubix_op_respond`], and poll again. They are
///   independent and may be performed concurrently;
/// * `{"state":"done",…}` — the result;
/// * `{"state":"error",…}` — the operation failed.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_op_poll(engine: u32, operation: u32) -> *mut u8 {
    let step = OPERATIONS
        .with_borrow_mut(|table| table.get_mut(operation).map(super::driver::Operation::step));

    match step {
        Some(Some(Step::Requests(requests))) => {
            let mut json = Json::new();
            json.object()
                .field("state", "requests")
                .key("requests")
                .array();
            for request in requests {
                json.object()
                    .field_number("id", u64::from(request.id))
                    .field("path", &request.path)
                    .field_bytes("body", &request.body)
                    .end_object();
            }
            json.end_array().end_object();
            into_json(&json.finish())
        }
        Some(Some(Step::Done(Ok(output)))) => ENGINES.with_borrow_mut(|table| {
            if let Some(engine) = table.get_mut(engine) {
                match engine.apply(&output) {
                    Ok(()) => into_json(&engine.render(&output)),
                    Err(error) => into_json(&render_error(&error)),
                }
            } else {
                into_json(&render_error(&ClientError::Verification(
                    "no such engine".into(),
                )))
            }
        }),
        Some(Some(Step::Done(Err(error)))) => into_json(&render_error(&error)),
        Some(None) => into_json(&render_error(&ClientError::Verification(
            "the operation stalled without asking for anything".into(),
        ))),
        None => into_json(&render_error(&ClientError::Verification(
            "no such operation".into(),
        ))),
    }
}

/// Releases an operation.
#[expect(unsafe_code, reason = "WebAssembly C-ABI export")]
#[unsafe(no_mangle)]
pub extern "C" fn fubix_op_free(operation: u32) {
    OPERATIONS.with_borrow_mut(|table| drop(table.remove(operation)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[expect(unsafe_code, reason = "test helper reading and freeing ABI buffers")]
    fn take(pointer: *mut u8) -> Vec<u8> {
        assert!(!pointer.is_null(), "expected a buffer");
        // SAFETY: the pointer came from `into_buffer`, whose layout is a
        // little-endian length followed by that many bytes.
        let (len, payload) = unsafe {
            let header = core::slice::from_raw_parts(pointer, 4);
            let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
            (
                len,
                core::slice::from_raw_parts(pointer.add(4), len).to_vec(),
            )
        };
        // SAFETY: freeing exactly what `into_buffer` allocated, exactly once.
        unsafe { fubix_free(pointer, len + 4) };
        payload
    }

    fn text(pointer: *mut u8) -> String {
        String::from_utf8(take(pointer)).expect("buffers carry UTF-8 JSON")
    }

    fn bytes_of(value: &str) -> (*const u8, usize) {
        (value.as_ptr(), value.len())
    }

    /// Opens an engine over a string that outlives the call.
    #[expect(unsafe_code, reason = "test helper calling FFI constructor")]
    fn engine_over(origin: &str) -> u32 {
        let (pointer, len) = bytes_of(origin);
        // SAFETY: `origin` is a live `&str` for the duration of the call.
        unsafe { fubix_engine_new(pointer, len, 1_700_000_000) }
    }

    #[test]
    fn abi_version_is_exported() {
        assert_eq!(fubix_abi_version(), ABI_VERSION);
    }

    #[test]
    fn handle_table_skips_in_use_handles_on_wraparound() {
        let mut table = Table::new();
        let first = table.insert("first");
        assert_eq!(first, 1);
        table.next = u32::MAX;
        let max_handle = table.insert("max");
        assert_eq!(max_handle, u32::MAX);
        // Wrap skips 0 and live handle 1, landing on 2.
        let wrapped = table.insert("wrapped");
        assert_eq!(wrapped, 2);
        assert_eq!(table.items.get(&1), Some(&"first"));
    }

    #[test]
    fn an_engine_reports_its_identity_state() {
        let engine = engine_over("https://drop.example");
        assert_ne!(engine, 0);

        let before = text(fubix_identity_json(engine));
        assert!(before.contains("\"present\":false"));
        assert!(before.contains("ephemeral"));

        let key = text(fubix_identity_generate(engine));
        assert!(key.starts_with("\"fbxrk1"), "{key}");

        let after = text(fubix_identity_json(engine));
        assert!(after.contains("\"present\":true"));
        assert!(after.contains("recoverable"));

        fubix_engine_free(engine);
    }

    #[test]
    #[expect(unsafe_code, reason = "test exercises FFI document builder")]
    fn a_document_is_built_across_calls_and_consumed_once() {
        let doc = fubix_doc_new();
        assert_ne!(doc, 0);
        let (title, title_len) = bytes_of("notes");
        let (name, name_len) = bytes_of("a.txt");
        let (label, label_len) = bytes_of("");
        let (content, content_len) = bytes_of("hello");
        // SAFETY: every pointer addresses a live string literal.
        unsafe {
            assert_eq!(fubix_doc_title(doc, title, title_len), 1);
            assert_eq!(
                fubix_doc_file(
                    doc,
                    name,
                    name_len,
                    0,
                    label,
                    label_len,
                    content,
                    content_len
                ),
                1
            );
        }
        let taken = take_document(doc).expect("the document exists");
        assert_eq!(taken.title.as_deref(), Some("notes"));
        assert_eq!(taken.files.len(), 1);
        assert!(take_document(doc).is_none(), "a document is consumed once");
    }

    #[test]
    #[expect(unsafe_code, reason = "test exercises FFI media kind rejection")]
    fn an_unknown_media_kind_is_refused() {
        let doc = fubix_doc_new();
        let (name, name_len) = bytes_of("a.txt");
        let (label, label_len) = bytes_of("");
        let (content, content_len) = bytes_of("x");
        // SAFETY: every pointer addresses a live string literal.
        let accepted = unsafe {
            fubix_doc_file(
                doc,
                name,
                name_len,
                99,
                label,
                label_len,
                content,
                content_len,
            )
        };
        assert_eq!(accepted, 0);
        fubix_doc_free(doc);
    }

    #[test]
    #[expect(unsafe_code, reason = "test exercises FFI error reporting")]
    fn operations_against_a_missing_engine_fail_rather_than_panic() {
        let (link, len) = bytes_of("v10/nonsense");
        // SAFETY: the pointer addresses a live string literal.
        assert_eq!(unsafe { fubix_op_open(4242, link, len) }, 0);
        let error = text(fubix_take_error());
        assert!(!error.is_empty());
    }

    #[test]
    #[expect(unsafe_code, reason = "test exercises FFI capability inspection")]
    fn a_capability_query_needs_no_network() {
        let engine = engine_over("https://drop.example");
        text(fubix_identity_generate(engine));

        let secrets = fubix_proto::keys::DropSecrets::generate().unwrap();
        let capability = fubix_proto::capability::Capability::owner(
            fubix_proto::suite::Version::CURRENT,
            secrets.scope,
            secrets.root,
            secrets.authority,
        );
        let link = capability.to_link("https://drop.example");
        let (pointer, len) = bytes_of(&link);
        // SAFETY: `link` is live for the duration of the call.
        let json = text(unsafe { fubix_capability_json(engine, pointer, len) });
        assert!(json.contains("\"tier\":\"control\""));
        assert!(json.contains("\"complete\":true"));
        assert!(json.contains("cannot be recalled"));
        assert!(json.contains("\"grid\""));
        fubix_engine_free(engine);
    }

    #[test]
    #[expect(
        unsafe_code,
        reason = "test exercises FFI Shelf round-trip and backup merge"
    )]
    fn a_sealed_shelf_round_trips_through_the_host() {
        let engine = engine_over("https://drop.example");
        text(fubix_identity_generate(engine));

        let payload = take(fubix_shelf_export(engine));
        // SAFETY: the slice is live for the duration of the call.
        let restored = text(unsafe { fubix_shelf_import(engine, payload.as_ptr(), payload.len()) });
        assert!(restored.contains("\"count\":0"));
        // SAFETY: the slice is live for the duration of the call.
        let merged =
            text(unsafe { fubix_shelf_import_backup(engine, payload.as_ptr(), payload.len()) });
        assert!(merged.contains("\"count\":0"));
        fubix_engine_free(engine);
    }

    #[test]
    fn the_honesty_statement_is_always_available() {
        let statement = text(fubix_honesty_statement());
        assert!(statement.contains("compelled"));
        assert!(statement.contains("independently obtained and verified native build"));
    }

    #[test]
    fn buffers_round_trip_without_leaking_length() {
        let payload = b"a payload of known length";
        let pointer = into_buffer(payload);
        assert_eq!(text(pointer), String::from_utf8_lossy(payload));
    }

    #[test]
    #[expect(unsafe_code, reason = "test exercises FFI null/oversized input bounds")]
    fn oversized_and_null_inputs_are_refused() {
        assert!(fubix_alloc(0).is_null());
        assert!(fubix_alloc(MAX_BUFFER + 1).is_null());
        // SAFETY: a null pointer with any length is rejected before any read.
        unsafe {
            assert!(input(core::ptr::null(), 8).is_none());
            assert!(input(core::ptr::null(), 0).is_some());
        }
    }
}
