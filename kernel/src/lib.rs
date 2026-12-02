//! Shared private capability implementation, independent of Python and Node.
//!
//! Language bindings must delegate identity-bearing encoding here. The legacy
//! profile is deliberately Python-compatible, including numeric kinds and
//! surrogate code points; normal JSON serializers are not substitutes for it.

pub mod binding;
pub mod caller_streams;
pub mod calls;
pub mod calls_v2;
pub mod codec;
pub mod composition;
pub mod composition_v2;
pub mod composition_v3;
pub mod contracts;
pub mod discovery;
pub mod handshake;
pub mod handshake_v2;
pub mod journal;
pub mod local_stream;
pub mod managed;
pub mod managed_v2;
pub mod operation_logs;
pub mod operations;
pub mod portable;
mod portable_json;
mod portable_schema;
pub mod portable_v2;
pub mod schema;
mod schema_alias;
mod schema_graph;
mod schema_legacy;
mod schema_pattern;
mod schema_reference;
mod schema_scoped;
mod schema_unicode;
pub mod streams;
pub mod transport;
pub mod transport_v2;
#[cfg(windows)]
mod windows_os;
