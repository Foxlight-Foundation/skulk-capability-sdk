//! Thin conversions for the shared parent-bound discovery codec.
use super::{portable_text, stream_error};
use napi::{
    Result,
    bindgen_prelude::{Buffer, Utf16String},
};
use napi_derive::napi;
use skulk_capability_kernel::discovery;
#[napi]
pub fn discovery_profile_digest() -> &'static str {
    discovery::profile_digest()
}
#[napi]
pub fn discovery_socket(source: Utf16String) -> Result<String> {
    discovery::socket(&portable_text(source)?).map_err(stream_error)
}
#[napi]
pub fn discovery_payload_size(source: Utf16String) -> Result<u32> {
    discovery::payload_size(&portable_text(source)?)
        .map(|s| s as u32)
        .map_err(stream_error)
}
#[napi]
pub fn discovery_request(
    startup: Utf16String,
    context: Utf16String,
    parent: Utf16String,
    sequence: Utf16String,
) -> Result<Buffer> {
    let sequence = portable_text(sequence)?
        .parse::<u64>()
        .map_err(|_| stream_error(skulk_capability_kernel::streams::StreamError::InvalidFrame))?;
    discovery::request(
        &portable_text(startup)?,
        &portable_text(context)?,
        &portable_text(parent)?,
        sequence,
    )
    .map(|f| Buffer::from(discovery::encode(&f)))
    .map_err(stream_error)
}
#[napi(object)]
pub struct DiscoveryFrame {
    pub metadata: Buffer,
    pub payload: Buffer,
}
#[napi]
pub fn decode_discovery_frame(packet: Buffer) -> Result<DiscoveryFrame> {
    let f = discovery::decode(&packet).map_err(stream_error)?;
    Ok(DiscoveryFrame {
        metadata: Buffer::from(f.metadata()),
        payload: Buffer::from(f.payload()),
    })
}
#[napi]
pub fn admit_discovery_request(startup: Utf16String, packet: Buffer) -> Result<Buffer> {
    discovery::admit(&portable_text(startup)?, &packet)
        .map(Buffer::from)
        .map_err(stream_error)
}
#[napi]
pub fn discovery_reply(
    startup: Utf16String,
    request: Utf16String,
    payload: Buffer,
    error: Option<String>,
) -> Result<Buffer> {
    if payload.len() > discovery::MAX_PAYLOAD_BYTES {
        return Err(stream_error(
            skulk_capability_kernel::streams::StreamError::HeaderBound,
        ));
    }
    discovery::reply(
        &portable_text(startup)?,
        &portable_text(request)?,
        payload.to_vec(),
        error.as_deref(),
    )
    .map(|f| Buffer::from(discovery::encode(&f)))
    .map_err(stream_error)
}
#[napi(object)]
pub struct DiscoveryReply {
    pub error: Option<String>,
    pub payload: Buffer,
}
#[napi]
pub fn discovery_response(
    startup: Utf16String,
    request: Utf16String,
    packet: Buffer,
) -> Result<DiscoveryReply> {
    let (error, payload) =
        discovery::response(&portable_text(startup)?, &portable_text(request)?, &packet)
            .map_err(stream_error)?;
    Ok(DiscoveryReply {
        error,
        payload: Buffer::from(payload),
    })
}

use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicU64, Ordering},
};

fn exchange_registry() -> &'static Mutex<BTreeMap<u64, Arc<discovery::Exchange>>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<u64, Arc<discovery::Exchange>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Allocate a cancellable discovery exchange slot without exposing a N-API class finalizer.
#[napi]
pub fn open_discovery_exchange() -> String {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut map) = exchange_registry().lock() {
        map.insert(id, Arc::new(discovery::Exchange::new()));
    }
    id.to_string()
}

/// Cancel and release an active or pending discovery exchange slot.
#[napi]
pub fn close_discovery_exchange(id: String) {
    let Ok(parsed) = id.parse::<u64>() else {
        return;
    };
    let removed = exchange_registry()
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&parsed));
    if let Some(exchange) = removed {
        exchange.close();
    }
}

/// Execute a framed parent-bound discovery exchange over `UnixStream` or verified Win32 named pipe.
#[napi]
pub async fn execute_discovery_exchange(
    id: String,
    startup: Utf16String,
    packet: Buffer,
    seconds: f64,
) -> Result<Buffer> {
    let parsed = id
        .parse::<u64>()
        .map_err(|_| napi::Error::new(napi::Status::InvalidArg, "invalid discovery exchange"))?;
    if !seconds.is_finite() || seconds < 0.0 {
        if let Ok(mut map) = exchange_registry().lock() {
            map.remove(&parsed);
        }
        return Err(napi::Error::new(
            napi::Status::InvalidArg,
            "invalid discovery timeout",
        ));
    }
    let startup = match portable_text(startup) {
        Ok(text) => text,
        Err(err) => {
            if let Ok(mut map) = exchange_registry().lock() {
                map.remove(&parsed);
            }
            return Err(err);
        }
    };
    let exchange = exchange_registry()
        .lock()
        .ok()
        .and_then(|map| map.get(&parsed).cloned());
    let Some(exchange) = exchange else {
        return Err(napi::Error::new(napi::Status::GenericFailure, "ECANCELLED"));
    };
    let result = exchange.execute(&startup, &packet, seconds).await;
    if let Ok(mut map) = exchange_registry().lock() {
        map.remove(&parsed);
    }
    result
        .map(Buffer::from)
        .map_err(|code| napi::Error::new(napi::Status::GenericFailure, code))
}
