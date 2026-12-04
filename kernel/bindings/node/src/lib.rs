//! Node-API binding to the same codec and journal, with no runtime process.
pub mod discovery;
use std::path::Path;
use std::sync::{Arc, Mutex};

use napi::bindgen_prelude::{Buffer, Utf16String};
use napi::{Error, Result, Status};
use napi_derive::napi;
use skulk_capability_kernel::{
    binding, calls, calls_v2, codec, composition, composition_v2, composition_v3, contracts,
    handshake, handshake_v2, journal, managed, managed_v2, operation_logs, operations, portable,
    portable_v2, schema, streams, transport, transport_v2,
};

/// Private qualification surface; source text avoids JavaScript number narrowing.
#[napi]
pub fn schema_matches(definition: String, instance: String) -> Result<bool> {
    schema::Schema::new(&definition)
        .map(|schema| schema.matches(&instance))
        .map_err(|_| Error::new(Status::InvalidArg, "invalid payload schema"))
}

/// Installed descriptor validation uses the owner's fixed root dialect.
#[napi]
pub fn schema_matches_installed(definition: String, instance: String) -> Result<bool> {
    schema::Schema::installed(&definition)
        .map(|schema| schema.matches(&instance))
        .map_err(|_| Error::new(Status::InvalidArg, "invalid payload schema"))
}

/// Exact managed installation-profile fingerprint; no authorization effects.
#[napi]
pub fn managed_profile_digest() -> String {
    managed::profile_digest().into()
}

/// Exact inference-capable managed profile fingerprint; no execution authority.
#[napi]
pub fn managed_v2_profile_digest() -> String {
    managed_v2::profile_digest().into()
}

/// Pure composition fingerprint, independently versioned from native transport.
#[napi]
pub fn composition_profile_digest() -> String {
    composition::profile_digest().into()
}

/// Admit metadata structurally without establishing host provenance.
#[napi]
pub fn composition_contract_json(name: String, source: Utf16String) -> Result<Buffer> {
    let source = portable_text(source)?;
    composition::Record::from_json(&name, &source)
        .map(|record| Buffer::from(record.canonical()))
        .map_err(|error| Error::new(Status::InvalidArg, error.to_string()))
}

/// Intersect host-owned active parent and live policy; never dispatch or replay.
#[napi]
pub fn admit_delegation_json(
    parent: Utf16String,
    request: Utf16String,
    policy: Utf16String,
    executor: Utf16String,
    request_bytes: Buffer,
    now_unix_ms: f64,
    scope_id: Utf16String,
) -> Result<Buffer> {
    let parent = portable_text(parent)?;
    let request = portable_text(request)?;
    let policy = portable_text(policy)?;
    let executor = portable_text(executor)?;
    let scope_id = portable_text(scope_id)?;
    if !now_unix_ms.is_finite()
        || now_unix_ms.fract() != 0.0
        || !(1.0..=9_007_199_254_740_991.0).contains(&now_unix_ms)
    {
        return Err(Error::new(
            Status::InvalidArg,
            "composition_expired: deadline is unavailable",
        ));
    }
    let result = (|| {
        let parent = composition::Record::from_json("Context", &parent)?;
        let request = composition::Record::from_json("DelegateRequest", &request)?;
        let policy = composition::Record::from_json("Policy", &policy)?;
        composition::admit(
            &parent,
            &request,
            &policy,
            &executor,
            &request_bytes,
            now_unix_ms as u64,
            &scope_id,
        )
    })();
    result
        .map(|record| Buffer::from(record.canonical()))
        .map_err(|error| Error::new(Status::InvalidArg, error.to_string()))
}

/// Pure composition fingerprint, independently versioned from native transport.
#[napi]
pub fn composition_v2_profile_digest() -> String {
    composition_v2::profile_digest().into()
}

/// Admit metadata structurally without establishing host provenance.
#[napi]
pub fn composition_v2_contract_json(name: String, source: Utf16String) -> Result<Buffer> {
    let source = portable_text(source)?;
    composition_v2::Record::from_json(&name, &source)
        .map(|record| Buffer::from(record.canonical()))
        .map_err(|error| Error::new(Status::InvalidArg, error.to_string()))
}

/// Intersect host-owned active parent and live policy; never dispatch or replay.
#[napi]
pub fn admit_delegation_v2_json(
    parent: Utf16String,
    request: Utf16String,
    policy: Utf16String,
    executor: Utf16String,
    request_bytes: Buffer,
    now_unix_ms: f64,
    scope_id: Utf16String,
) -> Result<Buffer> {
    let parent = portable_text(parent)?;
    let request = portable_text(request)?;
    let policy = portable_text(policy)?;
    let executor = portable_text(executor)?;
    let scope_id = portable_text(scope_id)?;
    if !now_unix_ms.is_finite()
        || now_unix_ms.fract() != 0.0
        || !(1.0..=9_007_199_254_740_991.0).contains(&now_unix_ms)
    {
        return Err(Error::new(
            Status::InvalidArg,
            "composition_expired: deadline is unavailable",
        ));
    }
    let result = (|| {
        let parent = composition_v2::Record::from_json("Context", &parent)?;
        let request = composition_v2::Record::from_json("DelegateRequest", &request)?;
        let policy = composition_v2::Record::from_json("Policy", &policy)?;
        composition_v2::admit(
            &parent,
            &request,
            &policy,
            &executor,
            &request_bytes,
            now_unix_ms as u64,
            &scope_id,
        )
    })();
    result
        .map(|record| Buffer::from(record.canonical()))
        .map_err(|error| Error::new(Status::InvalidArg, error.to_string()))
}

/// Pure composition fingerprint, independently versioned from native transport.
#[napi]
pub fn composition_v3_profile_digest() -> String {
    composition_v3::profile_digest().into()
}

/// Admit metadata structurally without establishing host provenance.
#[napi]
pub fn composition_v3_contract_json(name: String, source: Utf16String) -> Result<Buffer> {
    let source = portable_text(source)?;
    composition_v3::Record::from_json(&name, &source)
        .map(|record| Buffer::from(record.canonical()))
        .map_err(|error| Error::new(Status::InvalidArg, error.to_string()))
}

/// Intersect host-owned active parent and live policy; never dispatch or replay.
#[napi]
pub fn admit_delegation_v3_json(
    parent: Utf16String,
    request: Utf16String,
    policy: Utf16String,
    executor: Utf16String,
    request_bytes: Buffer,
    now_unix_ms: f64,
    scope_id: Utf16String,
) -> Result<Buffer> {
    let parent = portable_text(parent)?;
    let request = portable_text(request)?;
    let policy = portable_text(policy)?;
    let executor = portable_text(executor)?;
    let scope_id = portable_text(scope_id)?;
    if !now_unix_ms.is_finite()
        || now_unix_ms.fract() != 0.0
        || !(1.0..=9_007_199_254_740_991.0).contains(&now_unix_ms)
    {
        return Err(Error::new(
            Status::InvalidArg,
            "composition_expired: deadline is unavailable",
        ));
    }
    let result = (|| {
        let parent = composition_v3::Record::from_json("Context", &parent)?;
        let request = composition_v3::Record::from_json("DelegateRequest", &request)?;
        let policy = composition_v3::Record::from_json("Policy", &policy)?;
        composition_v3::admit(
            &parent,
            &request,
            &policy,
            &executor,
            &request_bytes,
            now_unix_ms as u64,
            &scope_id,
        )
    })();
    result
        .map(|record| Buffer::from(record.canonical()))
        .map_err(|error| Error::new(Status::InvalidArg, error.to_string()))
}

/// Native admission of a managed manifest or private inherited startup record.
#[napi]
pub fn managed_contract_json(name: String, source: Utf16String) -> Result<Buffer> {
    let source = portable_text(source)?;
    managed::validate_contract_json(&name, &source)
        .map(Buffer::from)
        .map_err(portable_error)
}

/// Full managed identity; never truncate or treat a digest as caller authority.
#[napi]
pub fn managed_contract_digest(name: String, source: Utf16String) -> Result<String> {
    let source = portable_text(source)?;
    managed::contract_digest(&name, &source).map_err(portable_error)
}

/// Exact explicit protocol-six handshake profile fingerprint.
#[napi]
pub fn handshake_profile_digest() -> String {
    handshake::profile_digest().into()
}

/// Parse a handshake structurally without treating it as a bound peer.
#[napi]
pub fn handshake_contract_json(name: String, source: Utf16String) -> Result<Buffer> {
    let source = portable_text(source)?;
    handshake::Record::from_json(&name, &source)
        .map(|record| Buffer::from(record.canonical()))
        .map_err(portable_error)
}

/// Derive a handshake from a native-admitted expected private startup.
#[napi]
pub fn managed_hello_json(
    name: String,
    startup: Utf16String,
    call_id: Option<Utf16String>,
) -> Result<Buffer> {
    let startup = portable_text(startup)?;
    let call_id = call_id.map(portable_text).transpose()?;
    managed::Record::from_json(&name, &startup)
        .and_then(|record| handshake::from_startup(&record, call_id.as_deref()))
        .map(|record| Buffer::from(record.canonical()))
        .map_err(portable_error)
}

/// Bind full public identities and the token to the expected startup/call.
#[napi]
pub fn managed_admit_hello_json(
    name: String,
    startup: Utf16String,
    source: Utf16String,
    call_id: Option<Utf16String>,
) -> Result<Buffer> {
    let startup = portable_text(startup)?;
    let source = portable_text(source)?;
    let call_id = call_id.map(portable_text).transpose()?;
    managed::Record::from_json(&name, &startup)
        .and_then(|record| handshake::admit(&record, &source, call_id.as_deref()))
        .map(|record| Buffer::from(record.canonical()))
        .map_err(portable_error)
}

/// Native admission of a managed manifest or private inherited startup record.
#[napi]
pub fn managed_v2_contract_json(name: String, source: Utf16String) -> Result<Buffer> {
    let source = portable_text(source)?;
    managed_v2::validate_contract_json(&name, &source)
        .map(Buffer::from)
        .map_err(portable_error)
}

/// Full managed identity; never truncate or treat a digest as caller authority.
#[napi]
pub fn managed_v2_contract_digest(name: String, source: Utf16String) -> Result<String> {
    let source = portable_text(source)?;
    managed_v2::contract_digest(&name, &source).map_err(portable_error)
}

/// Exact explicit protocol-six handshake profile fingerprint.
#[napi]
pub fn handshake_v2_profile_digest() -> String {
    handshake_v2::profile_digest().into()
}

/// Parse a handshake structurally without treating it as a bound peer.
#[napi]
pub fn handshake_v2_contract_json(name: String, source: Utf16String) -> Result<Buffer> {
    let source = portable_text(source)?;
    handshake_v2::Record::from_json(&name, &source)
        .map(|record| Buffer::from(record.canonical()))
        .map_err(portable_error)
}

/// Derive a handshake from a native-admitted expected private startup.
#[napi]
pub fn managed_v2_hello_json(
    name: String,
    startup: Utf16String,
    call_id: Option<Utf16String>,
) -> Result<Buffer> {
    let startup = portable_text(startup)?;
    let call_id = call_id.map(portable_text).transpose()?;
    managed_v2::Record::from_json(&name, &startup)
        .and_then(|record| handshake_v2::from_startup(&record, call_id.as_deref()))
        .map(|record| Buffer::from(record.canonical()))
        .map_err(portable_error)
}

/// Bind full public identities and the token to the expected startup/call.
#[napi]
pub fn managed_v2_admit_hello_json(
    name: String,
    startup: Utf16String,
    source: Utf16String,
    call_id: Option<Utf16String>,
) -> Result<Buffer> {
    let startup = portable_text(startup)?;
    let source = portable_text(source)?;
    let call_id = call_id.map(portable_text).transpose()?;
    managed_v2::Record::from_json(&name, &startup)
        .and_then(|record| handshake_v2::admit(&record, &source, call_id.as_deref()))
        .map(|record| Buffer::from(record.canonical()))
        .map_err(portable_error)
}

/// SDK 1.0 candidate canonical JSON with one bounded numeric meaning.
#[napi]
pub fn portable_canonical_json(source: Utf16String) -> Result<Buffer> {
    let source = portable_text(source)?;
    portable::canonical_json(&source)
        .map(Buffer::from)
        .map_err(portable_error)
}

/// Profile and protocol are mandatory; no annotation can select this contract.
#[napi]
pub fn portable_contract_json(name: String, source: Utf16String) -> Result<Buffer> {
    let source = portable_text(source)?;
    portable::validate_contract_json(&name, &source)
        .map(Buffer::from)
        .map_err(portable_error)
}

/// Explicit profile-two admission; never caller authority.
#[napi]
pub fn portable_v2_contract_json(name: String, source: Utf16String) -> Result<Buffer> {
    let source = portable_text(source)?;
    portable_v2::validate_contract_json(&name, &source)
        .map(Buffer::from)
        .map_err(portable_error)
}

/// Full profile/model-domain-separated digest of an admitted new contract.
#[napi]
pub fn portable_contract_digest(name: String, source: Utf16String) -> Result<String> {
    let source = portable_text(source)?;
    portable::contract_digest(&name, &source).map_err(portable_error)
}

/// Explicit profile-two admission; never caller authority.
#[napi]
pub fn portable_v2_contract_digest(name: String, source: Utf16String) -> Result<String> {
    let source = portable_text(source)?;
    portable_v2::contract_digest(&name, &source).map_err(portable_error)
}

/// Qualify portable validation through the generation-owned Node addon.
#[napi]
pub fn portable_schema_matches(definition: Utf16String, instance: Utf16String) -> Result<bool> {
    let definition = portable_text(definition)?;
    let instance = portable_text(instance)?;
    portable::Schema::new(&definition)
        .and_then(|schema| schema.matches(&instance))
        .map_err(portable_error)
}

fn portable_error(error: portable::PortableError) -> Error {
    Error::new(Status::InvalidArg, error.to_string())
}

fn portable_text(source: Utf16String) -> Result<String> {
    // N-API's UTF-8 conversion substitutes malformed UTF-16. Refuse it before
    // computing an identity instead of validating substituted content.
    if source.as_ref().len() > 262_144 {
        return Err(portable_error(portable::PortableError::Limit));
    }
    String::from_utf16(source.as_ref())
        .map_err(|_| portable_error(portable::PortableError::Unicode))
}

/// Profile fingerprint is derived from the same packaged normative contract.
#[napi]
pub fn portable_profile_digest() -> String {
    portable::profile_digest().into()
}

/// Explicit profile-two admission; never caller authority.
#[napi]
pub fn portable_v2_profile_digest() -> String {
    portable_v2::profile_digest().into()
}

/// Reusable immutable compiled schema; native storage owns its lifetime.
#[napi]
pub struct PortableSchema {
    schema: portable::Schema,
}

#[napi]
impl PortableSchema {
    /// Compile the closed profile before accepting any payload.
    #[napi(constructor)]
    pub fn new(source: Utf16String) -> Result<Self> {
        let source = portable_text(source)?;
        portable::Schema::new(&source)
            .map(|schema| Self { schema })
            .map_err(portable_error)
    }

    /// Reject malformed/over-budget data distinctly from a normal mismatch.
    #[napi]
    pub fn matches(&self, source: Utf16String) -> Result<bool> {
        let source = portable_text(source)?;
        self.schema.matches(&source).map_err(portable_error)
    }
}

fn codec_error(error: codec::CodecError) -> Error {
    Error::new(Status::InvalidArg, error.to_string())
}
fn journal_error(error: journal::JournalError) -> Error {
    Error::new(
        Status::GenericFailure,
        format!("{}: {}", binding::error_code(&error), error),
    )
}
fn points(value: Utf16String) -> Vec<u32> {
    char::decode_utf16(value.as_ref().iter().copied())
        .map(|value| match value {
            Ok(value) => u32::from(value),
            Err(value) => u32::from(value.unpaired_surrogate()),
        })
        .collect()
}

/// Canonical bytes from exact JSON text, without JavaScript JSON.parse narrowing.
#[napi]
pub fn canonical_json(input: String) -> Result<Buffer> {
    codec::canonical(&input)
        .map(Buffer::from)
        .map_err(codec_error)
}

/// Validate the versioned author contract and return native canonical bytes.
#[napi]
pub fn validate_contract_json(name: String, input: String) -> Result<Buffer> {
    contracts::Registry::packaged()
        .and_then(|registry| registry.validate_json(&name, &input))
        .map(Buffer::from)
        .map_err(|error| Error::new(Status::InvalidArg, error.to_string()))
}

/// Opaque native model whose bytes are retained until serialization/framing.
#[napi]
pub struct NativeAuthorContract {
    record: contracts::ValidatedContract,
}
#[napi]
impl NativeAuthorContract {
    /// The root/model name used to normalize this record.
    #[napi(getter)]
    pub fn name(&self) -> String {
        self.record.name().into()
    }
    /// Shared canonical serialization refuses nonsendable constructor values.
    #[napi]
    pub fn canonical(&self) -> Result<Buffer> {
        contracts::Registry::packaged()
            .and_then(|registry| registry.project_value(&self.record))
            .map(Buffer::from)
            .map_err(|_| Error::new(Status::InvalidArg, "contract cannot be serialized"))
    }
    /// Frame arbitrary media without serializing its bytes as Unicode.
    #[napi]
    pub fn stream_packet(&self) -> Result<Buffer> {
        let packet = contracts::Registry::packaged()
            .and_then(|registry| registry.stream_packet(&self.record))
            .map_err(|_| Error::new(Status::InvalidArg, "invalid stream contract"))?;
        streams::encode_packet(&packet)
            .map(Buffer::from)
            .map_err(stream_error)
    }
    /// Approved conversion data permits nested immutable constructor models.
    #[napi]
    pub fn constructor_input(&self) -> Result<String> {
        binding::constructor_transport(self.record.value()).map_err(codec_error)
    }
}
/// Both language bindings use the same constructor normalizer and projection.
#[napi]
pub fn validate_contract_value(name: String, tagged: String) -> Result<NativeAuthorContract> {
    let value = binding::constructor_tagged(&tagged).map_err(codec_error)?;
    let record = contracts::Registry::packaged()
        .and_then(|registry| {
            registry.validate_value(&name, &value, contracts::ConstructorForm::JavaScript)
        })
        .map_err(|_| Error::new(Status::InvalidArg, "invalid constructor value"))?;
    Ok(NativeAuthorContract { record })
}

/// Convert the language facade's tagged value; only the kernel serializes it.
#[napi]
pub fn canonical_tagged(input: String) -> Result<Buffer> {
    codec::encode(&binding::tagged(&input).map_err(codec_error)?)
        .map(Buffer::from)
        .map_err(codec_error)
}

/// Preserve scope Unicode and typed values before identity calculation.
#[napi]
pub fn input_digest_tagged(scope: Utf16String, input: String) -> Result<String> {
    codec::scoped_digest(
        &points(scope),
        binding::tagged(&input).map_err(codec_error)?,
    )
    .map_err(codec_error)
}

/// Early facade ownership, independent of journal creation or crash recovery.
#[napi]
pub struct NativeProcessFence {
    held: Mutex<Option<journal::Ownership>>,
}

#[napi]
impl NativeProcessFence {
    /// Release only after all facade metadata and adapter cleanup has finished.
    #[napi]
    pub fn close(&self) -> Result<()> {
        self.held
            .lock()
            .map_err(|_| journal_error(journal::JournalError::Busy))?
            .take();
        Ok(())
    }
}

/// Acquire the existing supervisor.lock without opening application job state.
#[napi]
pub async fn open_process_fence(directory: Utf16String) -> Result<NativeProcessFence> {
    let directory = portable_text(directory)?;
    let held = journal::Ownership::open(directory.into())
        .await
        .map_err(journal_error)?;
    Ok(NativeProcessFence {
        held: Mutex::new(Some(held)),
    })
}

fn bounded_limit(maximum: f64) -> Result<u64> {
    if !maximum.is_finite()
        || maximum.fract() != 0.0
        || !(0.0..=9_007_199_254_740_991.0).contains(&maximum)
    {
        return Err(Error::new(Status::InvalidArg, "invalid file size bound"));
    }
    Ok(maximum as u64)
}

/// Create or validate an owner-only private directory without following links.
#[napi]
pub fn ensure_private_directory(path: Utf16String) -> Result<()> {
    let path = portable_text(path)?;
    journal::ensure_private_directory(Path::new(&path)).map_err(journal_error)
}

/// Create or validate an owner-only private regular file without following links.
#[napi]
pub fn ensure_private_file(path: Utf16String) -> Result<()> {
    let path = portable_text(path)?;
    journal::ensure_private_file(Path::new(&path))
        .map(|_| ())
        .map_err(journal_error)
}

/// Validate an existing owner-only private regular file and its byte bound.
#[napi]
pub fn validate_private_file(path: Utf16String, maximum: f64) -> Result<()> {
    let path = portable_text(path)?;
    journal::validate_private_file(Path::new(&path), bounded_limit(maximum)?).map_err(journal_error)
}

/// Read an existing owner-only private regular file within its byte bound.
#[napi]
pub fn read_private_file(path: Utf16String, maximum: f64) -> Result<Buffer> {
    let path = portable_text(path)?;
    journal::read_private_file(Path::new(&path), bounded_limit(maximum)?)
        .map(Buffer::from)
        .map_err(journal_error)
}

/// Atomically stage and replace an owner-only private regular file inside `root`.
#[napi]
pub fn write_private_file_atomic(
    root: Utf16String,
    path: Utf16String,
    temporary_name: Utf16String,
    bytes: Buffer,
) -> Result<()> {
    let root = portable_text(root)?;
    let path = portable_text(path)?;
    let temporary_name = portable_text(temporary_name)?;
    journal::write_private_file_atomic(Path::new(&root), Path::new(&path), &temporary_name, &bytes)
        .map_err(journal_error)
}

/// Hash a bounded trusted runtime file (`async` to avoid blocking Node's event loop).
#[napi]
pub async fn measure_trusted_file(
    path: Utf16String,
    maximum: f64,
    follow_final_link: bool,
) -> Result<String> {
    let path = portable_text(path)?;
    let limit = bounded_limit(maximum)?;
    journal::measure_trusted_file_async(path.into(), limit, follow_final_link)
        .await
        .map_err(journal_error)
}

/// Read an owner-only regular disk file inherited on `stdin` (`fd 0`) on Windows.
#[napi]
pub fn read_private_stdin(maximum: f64) -> Result<Buffer> {
    let limit = bounded_limit(maximum)?;
    #[cfg(windows)]
    {
        journal::read_private_stdin(limit)
            .map(Buffer::from)
            .map_err(journal_error)
    }
    #[cfg(not(windows))]
    {
        let _ = limit;
        Err(Error::new(
            Status::InvalidArg,
            "read_private_stdin is only supported on Windows",
        ))
    }
}

/// Read and close an inherited owner-only regular disk `HANDLE` on Windows.
#[napi]
pub fn consume_private_selection_handle(handle: String, maximum: f64) -> Result<Buffer> {
    let limit = bounded_limit(maximum)?;
    #[cfg(windows)]
    {
        if handle.is_empty() || !handle.bytes().all(|b| b.is_ascii_digit()) {
            return Err(journal_error(journal::JournalError::PrivateFile));
        }
        let parsed = handle
            .parse::<u64>()
            .map_err(|_| journal_error(journal::JournalError::PrivateFile))?;
        journal::consume_private_handle(parsed, limit)
            .map(Buffer::from)
            .map_err(journal_error)
    }
    #[cfg(not(windows))]
    {
        let _ = (handle, limit);
        Err(Error::new(
            Status::InvalidArg,
            "consume_private_selection_handle is only supported on Windows",
        ))
    }
}

/// Experimental journal handle; callers explicitly release reconciliation
/// ownership and close handles. Each transaction owns a short SQLite connection.
#[napi]
pub struct NativeJournal {
    journal: operations::SharedJournal,
}
#[napi]
impl NativeJournal {
    #[napi(constructor)]
    pub fn new(path: String, bounds_json: String, now: f64) -> Result<Self> {
        if !now.is_finite() || now.fract() != 0.0 || !(0.0..=9_007_199_254_740_991.0).contains(&now)
        {
            return Err(Error::new(Status::InvalidArg, "invalid journal timestamp"));
        }
        Ok(Self {
            journal: operations::JournalGroup::new(
                binding::open(Path::new(&path), &bounds_json, now as i64).map_err(journal_error)?,
            ),
        })
    }
    /// Return canonical response JSON; payload kinds remain intact in this text.
    #[napi]
    pub fn transact(&self, request: String) -> Result<String> {
        let mut guard = self
            .journal
            .data
            .lock()
            .map_err(|_| Error::new(Status::GenericFailure, "native journal is busy"))?;
        let journal = guard
            .as_mut()
            .ok_or_else(|| Error::new(Status::InvalidArg, "native journal is closed"))?;
        String::from_utf8(binding::transact(journal, &request).map_err(journal_error)?)
            .map_err(|_| Error::new(Status::GenericFailure, "invalid native encoding"))
    }
    /// Fence reconciliation through the same file used by the Python owner.
    #[napi]
    pub fn acquire_ownership(&self) -> Result<()> {
        self.journal.acquire_ownership().map_err(journal_error)
    }
    /// Refuse releasing ownership while a native operation worker is live.
    #[napi]
    pub fn release_ownership(&self) -> Result<()> {
        self.journal.release_ownership().map_err(journal_error)
    }
    /// Close only after all scoped operation workers have stopped.
    #[napi]
    pub fn close(&self) -> Result<()> {
        self.journal.close().map_err(journal_error)
    }
}

fn stream_error(error: streams::StreamError) -> Error {
    Error::new(Status::GenericFailure, error.to_string())
}

/// Decoded native ingress keeps media binary and JSON number kinds exact.
#[napi(object)]
pub struct NativePacket {
    pub projection: String,
    pub media: Buffer,
}

/// Encode a capped legacy packet, never base64-expanding raw media.
#[napi]
pub fn encode_stream_packet(projection: String, media: Buffer) -> Result<Buffer> {
    if media.len() > streams::MAX_MEDIA_BYTES {
        return Err(stream_error(streams::StreamError::MediaBound));
    }
    let packet =
        streams::Packet::from_projection(&projection, media.to_vec()).map_err(stream_error)?;
    streams::encode_packet(&packet)
        .map(Buffer::from)
        .map_err(stream_error)
}

/// Validate binary framing before allocating its capped media projection.
#[napi]
pub fn decode_stream_packet(bytes: Buffer) -> Result<NativePacket> {
    let packet = streams::decode_packet(&bytes).map_err(stream_error)?;
    Ok(NativePacket {
        projection: packet.projection_json().map_err(stream_error)?,
        media: Buffer::from(packet.media),
    })
}

/// Direct in-process native transport. Language callback cleanup acknowledges
/// finish; AbortSignal/finally paths await close without blocking Node health.
#[napi]
pub struct NativeStream {
    inner: Arc<streams::Session>,
}
#[napi]
impl NativeStream {
    /// Independent input half-close; native failure wins over queued input.
    #[napi]
    pub async fn next_input(&self) -> Result<Option<NativePacket>> {
        let packet = self.inner.next_input().await.map_err(stream_error)?;
        packet
            .map(|packet| {
                Ok(NativePacket {
                    projection: self.inner.projection(&packet).map_err(stream_error)?,
                    media: Buffer::from(packet.media),
                })
            })
            .transpose()
    }
    /// Validate and send output, retaining its terminal until callback cleanup.
    #[napi]
    pub async fn send_output(&self, projection: Utf16String, media: Buffer) -> Result<()> {
        if media.len() > streams::MAX_MEDIA_BYTES {
            return Err(stream_error(streams::StreamError::MediaBound));
        }
        let projection = if self.inner.is_portable() {
            portable_text(projection)?
        } else {
            String::from_utf16_lossy(projection.as_ref())
        };
        let packet = self
            .inner
            .packet(&projection, media.to_vec())
            .map_err(stream_error)?;
        self.inner.send_output(packet).await.map_err(stream_error)
    }
    /// Publish terminal plus end after the facade has closed its iterator.
    #[napi]
    pub async fn finish(&self) -> Result<()> {
        self.inner.finish().await.map_err(stream_error)
    }
    /// Await owned task/socket teardown, including an explicit cancellation.
    #[napi]
    pub async fn close(&self) {
        self.inner.close().await;
    }
}

/// Caller media role, using the same compiled sequence/mode rules as the host.
#[napi]
pub struct NativeCallerStream {
    inner: Arc<skulk_capability_kernel::caller_streams::CallerSession>,
}
#[napi]
impl NativeCallerStream {
    /// Completed input is a half-close, independent of provider output.
    #[napi]
    pub async fn send_input(&self, projection: Utf16String, media: Buffer) -> Result<()> {
        if media.len() > streams::MAX_MEDIA_BYTES {
            return Err(stream_error(streams::StreamError::MediaBound));
        }
        let packet = self
            .inner
            .packet(&portable_text(projection)?, media.to_vec())
            .map_err(stream_error)?;
        self.inner.send_input(packet).await.map_err(stream_error)
    }
    /// Null requires provider terminal/end; control finalization is separate.
    #[napi]
    pub async fn next_output(&self) -> Result<Option<NativePacket>> {
        self.inner
            .next_output()
            .await
            .map_err(stream_error)?
            .map(|packet| {
                Ok(NativePacket {
                    projection: self.inner.projection(&packet).map_err(stream_error)?,
                    media: Buffer::from(packet.media),
                })
            })
            .transpose()
    }
    /// Require drained end and close; never fabricate delegate_finished.
    #[napi]
    pub async fn finish(&self) -> Result<()> {
        self.inner.finish().await.map_err(stream_error)
    }
    /// Fence operations and await the owned native tasks/socket.
    #[napi]
    pub async fn close(&self) {
        self.inner.close().await;
    }
}

/// Open a caller channel bound to admitted startup and host-assigned media ID.
#[napi]
pub async fn open_transport_v2_client_stream(
    startup: Utf16String,
    call_id: String,
    mode: String,
    seconds: Option<f64>,
) -> Result<NativeCallerStream> {
    let startup = managed_v2::Record::from_json("Startup", &portable_text(startup)?)
        .map_err(portable_error)?;
    let session = skulk_capability_kernel::caller_streams::CallerSession::open(
        &startup, &call_id, &mode, seconds,
    )
    .await
    .map_err(stream_error)?;
    Ok(NativeCallerStream {
        inner: Arc::new(session),
    })
}

/// Native authenticated stream setup; no runtime helper process is started.
#[napi]
pub async fn open_stream(
    socket: String,
    hello: String,
    call_id: String,
    mode: String,
    seconds: f64,
) -> Result<NativeStream> {
    let mode = streams::Mode::parse(&mode).map_err(stream_error)?;
    let session = streams::Session::open(&socket, &hello, &call_id, mode, seconds)
        .await
        .map_err(stream_error)?;
    Ok(NativeStream {
        inner: Arc::new(session),
    })
}

#[napi_derive::module_init]
fn initialize_reactor() {
    // Module initialization creates only the bounded native reactor. Actual
    // socket/provider activity starts solely through explicit stream methods.
    let runtime = streams::runtime_builder()
        .build()
        .expect("native reactor initialization failed");
    napi::bindgen_prelude::create_custom_tokio_runtime(runtime);
}

fn operation_error(error: operations::OperationError) -> Error {
    Error::new(Status::GenericFailure, error.to_string())
}

/// Native worker and callback bridge; language adapters contain backend behavior only.
#[napi]
pub struct NativeOperationRunner {
    inner: Arc<operations::Runner>,
    _ownership: Arc<Mutex<Option<journal::Ownership>>>,
}
impl Drop for NativeOperationRunner {
    fn drop(&mut self) {
        self.inner.request_close();
    }
}
#[napi]
impl NativeOperationRunner {
    /// Start one scope worker; duplicate starts do not duplicate submissions.
    #[napi]
    pub async fn start(&self) -> Result<()> {
        self.inner.start().await.map_err(operation_error)
    }
    /// Stop callbacks and await interruption persistence/worker cleanup.
    #[napi]
    pub async fn stop(&self) {
        self.inner.stop().await;
    }
    /// Reserve canonical scoped intent; the native engine owns default IDs and fences.
    #[napi]
    pub async fn reserve(&self, operation_id: Option<String>, payload: String) -> Result<String> {
        binding::status_json(
            self.inner
                .reserve(operation_id, payload)
                .await
                .map_err(operation_error)?,
        )
        .map_err(journal_error)
    }
    /// Read current local observation without backend work.
    #[napi]
    pub async fn status(&self, operation_id: String) -> Result<Option<String>> {
        self.inner
            .status(operation_id)
            .await
            .map_err(operation_error)?
            .map(binding::status_json)
            .transpose()
            .map_err(journal_error)
    }
    /// Persist cancellation intent; acknowledgment does not terminalize accepted work.
    #[napi]
    pub async fn cancel(&self, operation_id: String) -> Result<String> {
        binding::status_json(
            self.inner
                .cancel(operation_id)
                .await
                .map_err(operation_error)?,
        )
        .map_err(journal_error)
    }
    /// Read bounded log evidence under the same operation scope.
    #[napi]
    pub async fn log(&self, operation_id: String, offset: f64) -> Result<String> {
        if !offset.is_finite()
            || offset.fract() != 0.0
            || !(0.0..=9_007_199_254_740_992.0).contains(&offset)
        {
            return Err(Error::new(Status::InvalidArg, "invalid log offset"));
        }
        self.inner
            .log_page(operation_id, offset as u64)
            .await
            .map_err(operation_error)
    }
    /// Await current requests/advisories; expired requests are skipped natively.
    #[napi]
    pub async fn next_request(&self) -> Result<Option<String>> {
        self.inner
            .bridge
            .next()
            .await
            .map_err(operation_error)?
            .map(|command| command.json())
            .transpose()
            .map_err(operation_error)
    }
    /// A late/duplicate response cannot change a timed-out operation.
    #[napi]
    pub fn respond(&self, id: f64, response: String) -> Result<bool> {
        if !id.is_finite() || id.fract() != 0.0 || !(1.0..=9_007_199_254_740_991.0).contains(&id) {
            return Err(Error::new(Status::InvalidArg, "invalid callback identity"));
        }
        self.inner
            .bridge
            .respond(id as u64, &response)
            .map_err(operation_error)
    }
}

/// Construct scoped native scheduling around existing state; no external call occurs.
#[napi]
pub fn operation_runner(
    journal: &NativeJournal,
    logs: String,
    scope: String,
    poll_seconds: f64,
    adapter_seconds: f64,
    result_schema: String,
) -> Result<NativeOperationRunner> {
    let bounds = journal
        .journal
        .data
        .lock()
        .map_err(|_| Error::new(Status::GenericFailure, "native journal is busy"))?
        .as_ref()
        .ok_or_else(|| Error::new(Status::InvalidArg, "native journal is closed"))?
        .bounds();
    let logs = operation_logs::Logs::new(Path::new(&logs), bounds.log_bytes as u64)
        .map_err(journal_error)?;
    let inner = operations::Runner::new(
        journal.journal.clone(),
        logs,
        operations::Config {
            scope,
            poll_seconds,
            adapter_seconds,
        },
        &result_schema,
        None,
    )
    .map_err(operation_error)?;
    Ok(NativeOperationRunner {
        inner,
        _ownership: journal.journal.ownership.clone(),
    })
}

/// Independent protocol-six control/media fingerprint.
#[napi]
pub fn transport_profile_digest() -> String {
    transport::profile_digest().into()
}
/// Encode a closed native-admitted control; host authority is separate.
#[napi]
pub fn encode_portable_control(source: Utf16String) -> Result<Buffer> {
    let source = portable_text(source)?;
    transport::Control::from_json(&source)
        .map(|control| Buffer::from(transport::encode_control(&control)))
        .map_err(stream_error)
}
/// Return canonical control bytes after complete framing and profile checks.
#[napi]
pub fn decode_portable_control(bytes: Buffer) -> Result<Buffer> {
    transport::decode_control(&bytes)
        .map(|control| Buffer::from(control.canonical()))
        .map_err(stream_error)
}
/// Frame portable scalar JSON and a separate bounded binary attachment.
#[napi]
pub fn encode_portable_packet(projection: Utf16String, media: Buffer) -> Result<Buffer> {
    if media.len() > streams::MAX_MEDIA_BYTES {
        return Err(stream_error(streams::StreamError::MediaBound));
    }
    let projection = portable_text(projection)?;
    transport::packet(&projection, media.to_vec())
        .and_then(|packet| transport::encode_packet(&packet))
        .map(Buffer::from)
        .map_err(stream_error)
}
/// No legacy transport fallback is permitted.
#[napi]
pub fn decode_portable_packet(bytes: Buffer) -> Result<NativePacket> {
    let packet = transport::decode_packet(&bytes).map_err(stream_error)?;
    Ok(NativePacket {
        projection: transport::projection(&packet).map_err(stream_error)?,
        media: Buffer::from(packet.media),
    })
}
/// Derive endpoint and hello from native-admitted startup, never arbitrary hello text.
#[napi]
pub async fn open_portable_stream(
    startup: Utf16String,
    call_id: String,
    mode: String,
    seconds: f64,
) -> Result<NativeStream> {
    let startup =
        managed::Record::from_json("Startup", &portable_text(startup)?).map_err(portable_error)?;
    let mode = streams::Mode::parse(&mode).map_err(stream_error)?;
    let session = streams::Session::open_portable(&startup, &call_id, mode, seconds)
        .await
        .map_err(stream_error)?;
    Ok(NativeStream {
        inner: Arc::new(session),
    })
}
/// Protected native control channel; interrupted I/O invalidates subsequent work.
#[napi]
pub struct NativeControl {
    inner: Arc<transport::Channel>,
}
#[napi]
impl NativeControl {
    /// Receive owned native-admitted canonical bytes.
    #[napi]
    pub async fn receive(&self) -> Result<Buffer> {
        self.inner
            .receive()
            .await
            .map(|record| Buffer::from(record.canonical()))
            .map_err(stream_error)
    }
    /// Validate then send under the channel's single absolute deadline.
    #[napi]
    pub async fn send(&self, source: Utf16String) -> Result<()> {
        let control =
            transport::Control::from_json(&portable_text(source)?).map_err(stream_error)?;
        self.inner.send(&control).await.map_err(stream_error)
    }
    /// Await task/socket teardown without replaying outstanding work.
    #[napi]
    pub async fn close(&self) {
        self.inner.close().await;
    }
}
/// Open only the startup-bound endpoint; host signature/caller checks are separate.
#[napi]
pub async fn open_portable_control(startup: Utf16String, seconds: f64) -> Result<NativeControl> {
    let startup =
        managed::Record::from_json("Startup", &portable_text(startup)?).map_err(portable_error)?;
    let channel = transport::Channel::connect(&startup, seconds)
        .await
        .map_err(stream_error)?;
    Ok(NativeControl {
        inner: Arc::new(channel),
    })
}

/// Independent protocol-six control/media fingerprint.
#[napi]
pub fn transport_v2_profile_digest() -> String {
    transport_v2::profile_digest().into()
}
/// Encode a closed native-admitted control; host authority is separate.
#[napi]
pub fn encode_transport_v2_control(source: Utf16String) -> Result<Buffer> {
    let source = portable_text(source)?;
    transport_v2::Control::from_json(&source)
        .map(|control| Buffer::from(transport_v2::encode_control(&control)))
        .map_err(stream_error)
}
/// Return canonical control bytes after complete framing and profile checks.
#[napi]
pub fn decode_transport_v2_control(bytes: Buffer) -> Result<Buffer> {
    transport_v2::decode_control(&bytes)
        .map(|control| Buffer::from(control.canonical()))
        .map_err(stream_error)
}
/// Frame portable scalar JSON and a separate bounded binary attachment.
#[napi]
pub fn encode_transport_v2_packet(projection: Utf16String, media: Buffer) -> Result<Buffer> {
    if media.len() > streams::MAX_MEDIA_BYTES {
        return Err(stream_error(streams::StreamError::MediaBound));
    }
    let projection = portable_text(projection)?;
    transport_v2::packet(&projection, media.to_vec())
        .and_then(|packet| transport_v2::encode_packet(&packet))
        .map(Buffer::from)
        .map_err(stream_error)
}
/// No legacy transport fallback is permitted.
#[napi]
pub fn decode_transport_v2_packet(bytes: Buffer) -> Result<NativePacket> {
    let packet = transport_v2::decode_packet(&bytes).map_err(stream_error)?;
    Ok(NativePacket {
        projection: transport_v2::projection(&packet).map_err(stream_error)?,
        media: Buffer::from(packet.media),
    })
}

/// Admit a bounded header hint before allocating its separate raw media body.
#[napi]
pub fn transport_v2_media_size(header: Buffer) -> Result<u32> {
    transport_v2::media_size(&header)
        .map(|size| size as u32)
        .map_err(stream_error)
}

/// Pure native host observation; no socket, credential or execution authority.
#[napi]
pub struct TransportV2Observer {
    inner: streams::HostObserver,
}

#[napi]
impl TransportV2Observer {
    /// Bind a structural observer to an exact call and streaming mode.
    #[napi(constructor)]
    pub fn new(call_id: Utf16String, mode: Utf16String) -> Result<Self> {
        let call_id = portable_text(call_id)?;
        let mode = portable_text(mode)?;
        Ok(Self {
            inner: streams::HostObserver::new(&call_id, &mode).map_err(stream_error)?,
        })
    }
    /// Admit exact caller sequencing and half-close through the shared kernel.
    #[napi]
    pub fn accept_input(&mut self, bytes: Buffer) -> Result<NativePacket> {
        let packet = self.inner.accept_input(&bytes).map_err(stream_error)?;
        Ok(NativePacket {
            projection: transport_v2::projection(&packet).map_err(stream_error)?,
            media: Buffer::from(packet.media),
        })
    }
    /// Admit provider output and its exact terminal/end acknowledgment.
    #[napi]
    pub fn accept_output(&mut self, bytes: Buffer) -> Result<NativePacket> {
        let packet = self.inner.accept_output(&bytes).map_err(stream_error)?;
        Ok(NativePacket {
            projection: transport_v2::projection(&packet).map_err(stream_error)?,
            media: Buffer::from(packet.media),
        })
    }
    /// Report a successful half-close or server-only input direction.
    #[napi(getter)]
    pub fn input_completed(&self) -> bool {
        self.inner.input_completed()
    }
    /// Report a terminal independently of the required end/control completion.
    #[napi(getter)]
    pub fn output_terminated(&self) -> bool {
        self.inner.output_terminated()
    }
    /// Report the exact terminal/end pair, not host authorization or control success.
    #[napi(getter)]
    pub fn finished(&self) -> bool {
        self.inner.finished()
    }
    /// Report an irreversible framing/lifecycle failure without content.
    #[napi(getter)]
    pub fn failed(&self) -> bool {
        self.inner.failed()
    }
}
/// Derive endpoint and hello from native-admitted startup, never arbitrary hello text.
#[napi]
pub async fn open_transport_v2_stream(
    startup: Utf16String,
    call_id: String,
    mode: String,
    seconds: Option<f64>,
) -> Result<NativeStream> {
    let startup = managed_v2::Record::from_json("Startup", &portable_text(startup)?)
        .map_err(portable_error)?;
    let mode = streams::Mode::parse(&mode).map_err(stream_error)?;
    let session = streams::Session::open_inference(&startup, &call_id, mode, seconds)
        .await
        .map_err(stream_error)?;
    Ok(NativeStream {
        inner: Arc::new(session),
    })
}
/// Protected native control channel; interrupted I/O invalidates subsequent work.
#[napi]
pub struct NativeControlV2 {
    inner: Arc<transport_v2::Channel>,
}
#[napi]
impl NativeControlV2 {
    /// Receive owned native-admitted canonical bytes.
    #[napi]
    pub async fn receive(&self) -> Result<Buffer> {
        self.inner
            .receive()
            .await
            .map(|record| Buffer::from(record.canonical()))
            .map_err(stream_error)
    }
    /// Validate then send under the channel's single absolute deadline.
    #[napi]
    pub async fn send(&self, source: Utf16String) -> Result<()> {
        let control =
            transport_v2::Control::from_json(&portable_text(source)?).map_err(stream_error)?;
        self.inner.send(&control).await.map_err(stream_error)
    }
    /// Await task/socket teardown without replaying outstanding work.
    #[napi]
    pub async fn close(&self) {
        self.inner.close().await;
    }
}
/// Open only the startup-bound endpoint; host signature/caller checks are separate.
#[napi]
pub async fn open_transport_v2_control(
    startup: Utf16String,
    seconds: f64,
) -> Result<NativeControlV2> {
    let startup = managed_v2::Record::from_json("Startup", &portable_text(startup)?)
        .map_err(portable_error)?;
    let channel = transport_v2::Channel::connect(&startup, seconds)
        .await
        .map_err(stream_error)?;
    Ok(NativeControlV2 {
        inner: Arc::new(channel),
    })
}

/// Independent composed-call profile; metadata validation grants no authority.
#[napi]
pub fn calls_profile_digest() -> String {
    calls::profile_digest().into()
}

/// Admit metadata before host body allocation; complete framing remains required.
#[napi]
pub fn call_payload_size(source: Utf16String) -> Result<u32> {
    calls::payload_size(&portable_text(source)?)
        .map(|size| size as u32)
        .map_err(stream_error)
}

/// Validate metadata/body binding and preserve exact request bytes.
#[napi]
pub fn encode_call_frame(source: Utf16String, payload: Buffer) -> Result<Buffer> {
    if payload.len() > calls::MAX_PAYLOAD_BYTES {
        return Err(stream_error(streams::StreamError::HeaderBound));
    }
    calls::Frame::from_json(&portable_text(source)?, payload.to_vec())
        .map(|frame| Buffer::from(calls::encode(&frame)))
        .map_err(stream_error)
}

/// Defensive copies from one complete native-admitted frame.
#[napi(object)]
pub struct CallFrame {
    /// Canonical closed metadata; copying it does not establish host authority.
    pub metadata: Buffer,
    /// Exact separately owned raw JSON body, without implicit reserialization.
    pub payload: Buffer,
}

/// Refuse malformed framing before exposing separately owned bytes.
#[napi]
pub fn decode_call_frame(packet: Buffer) -> Result<CallFrame> {
    let frame = calls::decode(&packet).map_err(stream_error)?;
    Ok(CallFrame {
        metadata: Buffer::from(frame.metadata()),
        payload: Buffer::from(frame.payload()),
    })
}

/// One startup-bound composed-call channel with native uncertain-I/O fencing.
#[napi]
pub struct NativeCallControl {
    inner: Arc<transport::Channel>,
}

#[napi]
impl NativeCallControl {
    /// Receive closed metadata and exact body; never guess an older profile.
    #[napi]
    pub async fn receive(&self) -> Result<CallFrame> {
        let frame = self.inner.receive_call().await.map_err(stream_error)?;
        Ok(CallFrame {
            metadata: Buffer::from(frame.metadata()),
            payload: Buffer::from(frame.payload()),
        })
    }
    /// Validate exact byte binding then await bounded backpressure without replay.
    #[napi]
    pub async fn send(&self, source: Utf16String, payload: Buffer) -> Result<()> {
        if payload.len() > calls::MAX_PAYLOAD_BYTES {
            return Err(stream_error(streams::StreamError::HeaderBound));
        }
        let frame = calls::Frame::from_json(&portable_text(source)?, payload.to_vec())
            .map_err(stream_error)?;
        self.inner.send_call(&frame).await.map_err(stream_error)
    }
    /// Fence pending operations and await native socket/timer cleanup.
    #[napi]
    pub async fn close(&self) {
        self.inner.close().await;
    }
}

/// Derive endpoint/hello natively; trusted host root admission remains separate.
#[napi]
pub async fn open_call_control(startup: Utf16String, seconds: f64) -> Result<NativeCallControl> {
    let startup =
        managed::Record::from_json("Startup", &portable_text(startup)?).map_err(portable_error)?;
    let channel = transport::Channel::connect(&startup, seconds)
        .await
        .map_err(stream_error)?;
    Ok(NativeCallControl {
        inner: Arc::new(channel),
    })
}

/// Independent composed-call profile; metadata validation grants no authority.
#[napi]
pub fn calls_v2_profile_digest() -> String {
    calls_v2::profile_digest().into()
}

/// Admit metadata before host body allocation; complete framing remains required.
#[napi]
pub fn call_v2_payload_size(source: Utf16String) -> Result<u32> {
    calls_v2::payload_size(&portable_text(source)?)
        .map(|size| size as u32)
        .map_err(stream_error)
}

/// Validate metadata/body binding and preserve exact request bytes.
#[napi]
pub fn encode_call_v2_frame(source: Utf16String, payload: Buffer) -> Result<Buffer> {
    if payload.len() > calls_v2::MAX_PAYLOAD_BYTES {
        return Err(stream_error(streams::StreamError::HeaderBound));
    }
    calls_v2::Frame::from_json(&portable_text(source)?, payload.to_vec())
        .map(|frame| Buffer::from(calls_v2::encode(&frame)))
        .map_err(stream_error)
}

/// Defensive copies from one complete native-admitted frame.
#[napi(object)]
pub struct CallV2Frame {
    /// Canonical closed metadata; copying it does not establish host authority.
    pub metadata: Buffer,
    /// Exact separately owned raw JSON body, without implicit reserialization.
    pub payload: Buffer,
}

/// Refuse malformed framing before exposing separately owned bytes.
#[napi]
pub fn decode_call_v2_frame(packet: Buffer) -> Result<CallV2Frame> {
    let frame = calls_v2::decode(&packet).map_err(stream_error)?;
    Ok(CallV2Frame {
        metadata: Buffer::from(frame.metadata()),
        payload: Buffer::from(frame.payload()),
    })
}

/// One startup-bound composed-call channel with native uncertain-I/O fencing.
#[napi]
pub struct NativeCallControlV2 {
    inner: Arc<transport_v2::Channel>,
}

#[napi]
impl NativeCallControlV2 {
    /// Receive closed metadata and exact body; never guess an older profile.
    #[napi]
    pub async fn receive(&self) -> Result<CallV2Frame> {
        let frame = self.inner.receive_call().await.map_err(stream_error)?;
        Ok(CallV2Frame {
            metadata: Buffer::from(frame.metadata()),
            payload: Buffer::from(frame.payload()),
        })
    }
    /// Validate exact byte binding then await bounded backpressure without replay.
    #[napi]
    pub async fn send(&self, source: Utf16String, payload: Buffer) -> Result<()> {
        if payload.len() > calls_v2::MAX_PAYLOAD_BYTES {
            return Err(stream_error(streams::StreamError::HeaderBound));
        }
        let frame = calls_v2::Frame::from_json(&portable_text(source)?, payload.to_vec())
            .map_err(stream_error)?;
        self.inner.send_call(&frame).await.map_err(stream_error)
    }
    /// Fence pending operations and await native socket/timer cleanup.
    #[napi]
    pub async fn close(&self) {
        self.inner.close().await;
    }
}

/// Derive endpoint/hello natively; trusted host root admission remains separate.
#[napi]
pub async fn open_call_v2_control(
    startup: Utf16String,
    seconds: f64,
) -> Result<NativeCallControlV2> {
    let startup = managed_v2::Record::from_json("Startup", &portable_text(startup)?)
        .map_err(portable_error)?;
    let channel = transport_v2::Channel::connect(&startup, seconds)
        .await
        .map_err(stream_error)?;
    Ok(NativeCallControlV2 {
        inner: Arc::new(channel),
    })
}
