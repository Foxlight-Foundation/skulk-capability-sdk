"""Public app handlers exercised against the actual released native wire ABI.

The peer is independent account-free test infrastructure, not a replacement
kernel or an assertion of production host authority. Missing native packages
are an explicit collection failure in this separately invoked suite.
"""

import asyncio
import hashlib
import json
import os
import tempfile
import time
from collections.abc import AsyncGenerator, AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

import _skulk_capability_kernel as native  # pyright: ignore[reportMissingModuleSource]
import pytest
from pydantic import JsonValue, TypeAdapter

from skulk_capability_sdk.application import (
    ApplicationStartup,
    CapabilityApp,
    InputFrame,
    Invocation,
    OutputFrame,
)

_OBJECT: TypeAdapter[dict[str, JsonValue]] = TypeAdapter(dict[str, JsonValue])
_OBJECTS: TypeAdapter[list[dict[str, JsonValue]]] = TypeAdapter(
    list[dict[str, JsonValue]]
)
_ROOT = Path(__file__).resolve().parents[1]
type Mode = Literal["unary", "server_streaming", "client_streaming", "bidirectional"]


def document(value: object) -> bytes:
    """Encode synthetic JSON while preserving numeric and Unicode kinds."""
    return json.dumps(value, allow_nan=False).encode()


def startup_value(socket: str, stream_socket: str, mode: Mode) -> dict[str, JsonValue]:
    """Adapt a frozen native startup through its actual published validators."""
    cases = _OBJECTS.validate_python(
        _OBJECT.validate_json(
            (_ROOT / "kernel/contracts/managed-v2-cases.json").read_bytes()
        )["cases"]
    )
    value = _OBJECT.validate_json(
        str(
            next(
                c["canonical"]
                for c in cases
                if c["name"] == "Startup" and c.get("canonical")
            )
        )
    )
    value.update(socket=socket, stream_socket=stream_socket, token="a" * 64)
    manifest = _OBJECT.validate_python(value["manifest"])
    contracts = _OBJECT.validate_python(manifest["contracts"])
    descriptor = _OBJECTS.validate_python(contracts["descriptors"])[0]
    descriptor.update(behavior="inference", processing_domain="external", io_mode=mode)
    if mode in {"client_streaming", "bidirectional"}:
        descriptor["input_chunk_schema"] = {"type": "object", "required": ["input"]}
    if mode in {"server_streaming", "bidirectional"}:
        descriptor["output_chunk_schema"] = {"type": "object", "required": ["output"]}
    if mode != "unary":
        descriptor["output_schema"] = {"type": "object", "required": ["output"]}
    contracts["descriptors"] = [descriptor]
    manifest.update(effect="inference", contracts=contracts)
    value["manifest"] = manifest
    value["manifest_digest"] = native.ManagedV2Contract.from_json(
        "Manifest", document(manifest).decode()
    ).digest
    return value


async def header(reader: asyncio.StreamReader) -> bytes:
    """Read an independent bounded length-prefixed native header."""
    size = int.from_bytes(await reader.readexactly(4), "big")
    assert 2 <= size <= 262144
    return await reader.readexactly(size)


@dataclass
class Peer:
    """Own one synthetic host connection and the actual public app task."""

    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    app_task: asyncio.Task[None]
    startup: dict[str, JsonValue]
    streams: asyncio.Queue[tuple[asyncio.StreamReader, asyncio.StreamWriter]]

    async def send(self, kind: str, payload: bytes = b"", **fields: JsonValue) -> None:
        """Write only frames accepted by the real compiled calls encoder."""
        self.writer.write(
            native.encode_call_v2_frame(
                document(
                    {
                        "protocol": 2,
                        "contract_profile": "skulk.calls/2",
                        "profile_digest": native.calls_v2_profile_digest(),
                        "kind": kind,
                        "payload_size": len(payload),
                        **fields,
                    }
                ).decode(),
                payload,
            )
        )
        await self.writer.drain()

    async def receive(self) -> tuple[dict[str, JsonValue], bytes]:
        """Read and independently re-admit the complete actual response frame."""
        raw = await header(self.reader)
        value = _OBJECT.validate_json(raw)
        body = await self.reader.readexactly(native.call_v2_payload_size(raw.decode()))
        admitted, payload = native.decode_call_v2_frame(
            len(raw).to_bytes(4, "big") + raw + body
        )
        assert _OBJECT.validate_json(admitted) == value
        return value, payload

    async def invoke(
        self,
        call_id: str = "call-1",
        *,
        payload: bytes = b'{ "input" : "hello" }',
        seconds: float | None = None,
        wrong_revision: bool = False,
        version: str | None = None,
        wrong_version: bool = False,
        allowed_targets: tuple[dict[str, JsonValue], ...] = (),
        capability_id: str | None = None,
        caller_id: str = "client:synthetic-private",
    ) -> dict[str, JsonValue]:
        """Bind an original caller to exact target and raw request bytes."""
        manifest = _OBJECT.validate_python(self.startup["manifest"])
        contracts = _OBJECT.validate_python(manifest["contracts"])
        descriptor = next(
            d
            for d in _OBJECTS.validate_python(contracts["descriptors"])
            if (version is None or d["version"] == version)
            and (capability_id is None or d["id"] == capability_id)
        )
        target: dict[str, JsonValue] = {
            "node_id": self.startup["node_id"],
            "capability_id": descriptor["id"],
            "version": "9.9.9" if wrong_version else descriptor["version"],
            "behavior": descriptor["behavior"],
            "processing_domain": descriptor["processing_domain"],
            "descriptor_revision": "b" * 64
            if wrong_revision
            else native.portable_v2_contract_digest(
                "Descriptor", document(descriptor).decode()
            ),
        }
        context: dict[str, JsonValue] = {
            "protocol": 3,
            "contract_profile": "skulk.composition/3",
            "profile_digest": native.composition_v3_profile_digest(),
            "kind": "context",
            "caller_id": caller_id,
            "caller_kind": "client",
            "issuer_node_id": "core-profile:synthetic",
            "policy_revision": "a" * 64,
            "root_scope_id": "1" * 64,
            "scope_id": "1" * 64,
            "parent_scope_id": None,
            "executor": target,
            "allowed_targets": [target, *allowed_targets],
            "allowed_processing_domains": [target["processing_domain"]],
            "ancestry": [],
            "request_sha256": hashlib.sha256(payload).hexdigest(),
            "deadline_unix_ms": None
            if seconds is None
            else time.time_ns() // 1_000_000 + int(seconds * 1000) + 1000,
        }
        await self.send(
            "invoke",
            payload,
            call_id=call_id,
            mode=descriptor["io_mode"],
            context=context,
            remaining_seconds=seconds,
        )
        return context

    async def health(self) -> None:
        """Prove the sole reader handles health independently of model silence."""
        await self.send("health", nonce="health-1", ready=False, surfaces=[])
        value, body = await asyncio.wait_for(self.receive(), 2)
        assert (
            value["kind"] == "health"
            and value["nonce"] == "health-1"
            and value["ready"] is True
            and body == b""
        )


class ServingApplication(Protocol):
    """A source app or independently launched installed-SDK process."""

    async def serve(self, configuration_descriptor: int) -> None: ...


@asynccontextmanager
async def running(
    app: ServingApplication,
    mode: Mode = "unary",
    *,
    concurrency: int = 1,
    startup_seconds: int | None = None,
    variants: tuple[tuple[str, Mode], ...] = (),
    result_schema: dict[str, JsonValue] | bool | None = None,
    input_schema: dict[str, JsonValue] | bool | None = None,
    node_id: str | None = None,
    credential_inputs: list[dict[str, JsonValue]] | None = None,
    credential_config: str | None = None,
    descriptors: list[dict[str, JsonValue]] | None = None,
    operations: dict[str, JsonValue] | None = None,
    configuration: dict[str, JsonValue] | None = None,
) -> AsyncGenerator[Peer]:
    """Use real compiled startup/control/stream channels and drain all sockets."""
    writers: list[asyncio.StreamWriter] = []
    connected: asyncio.Queue[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = (
        asyncio.Queue()
    )
    streams: asyncio.Queue[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = (
        asyncio.Queue()
    )
    with tempfile.TemporaryDirectory(
        prefix="native-app-", dir=None if os.name == "nt" else "/tmp"
    ) as directory:
        control_path, stream_path = (
            str(Path(directory) / "control"),
            str(Path(directory) / "stream"),
        )
        value = startup_value(control_path, stream_path, mode)
        if node_id is not None:
            value["node_id"] = node_id
        manifest = _OBJECT.validate_python(value["manifest"])
        if credential_inputs is not None:
            manifest["credential_inputs"] = TypeAdapter(list[JsonValue]).validate_json(
                document(credential_inputs)
            )
        value["credential_config"] = credential_config
        contracts = _OBJECT.validate_python(manifest["contracts"])
        if configuration is not None:
            contracts["configuration_schema"] = True
        value["configuration"] = configuration
        if descriptors is not None:
            contracts["descriptors"] = TypeAdapter(list[JsonValue]).validate_json(
                document(descriptors)
            )
        manifest["operations"] = operations
        if variants:
            variant_descriptors: list[dict[str, JsonValue]] = []
            for version, variant_mode in variants:
                variant = startup_value(control_path, stream_path, variant_mode)
                variant_manifest = _OBJECT.validate_python(variant["manifest"])
                variant_contracts = _OBJECT.validate_python(
                    variant_manifest["contracts"]
                )
                descriptor = _OBJECTS.validate_python(variant_contracts["descriptors"])[
                    0
                ]
                descriptor["version"] = version
                variant_descriptors.append(descriptor)
            contracts["descriptors"] = TypeAdapter(list[JsonValue]).validate_json(
                document(variant_descriptors)
            )
        for field, schema in (
            ("input_schema", input_schema),
            ("output_schema", result_schema),
        ):
            if schema is not None:
                result_descriptors = _OBJECTS.validate_python(contracts["descriptors"])
                for descriptor in result_descriptors:
                    descriptor[field] = schema
                contracts["descriptors"] = TypeAdapter(list[JsonValue]).validate_json(
                    document(result_descriptors)
                )
        manifest["contracts"] = contracts
        bounds = _OBJECT.validate_python(manifest["bounds"])
        bounds["concurrency"] = concurrency
        if startup_seconds is not None:
            bounds["startup_seconds"] = startup_seconds
        manifest["bounds"] = bounds
        value["manifest"] = manifest
        value["manifest_digest"] = native.ManagedV2Contract.from_json(
            "Manifest", document(manifest).decode()
        ).digest
        record = native.ManagedV2Contract.from_json("Startup", document(value).decode())

        def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writers.append(writer)
            connected.put_nowait((reader, writer))

        def accept_stream(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            writers.append(writer)
            streams.put_nowait((reader, writer))

        from skulk_capability_sdk._local_ipc import start_local_server
        from skulk_capability_sdk.storage import open_private_create, secure_directory

        server = await start_local_server(accept, control_path)
        stream_server = await start_local_server(accept_stream, stream_path)
        private_dir = Path(directory) / "startup_dir"
        secure_directory(private_dir)
        startup_fd = open_private_create(private_dir / "startup.json", exclusive=True)
        os.write(startup_fd, record.canonical())
        os.lseek(startup_fd, 0, os.SEEK_SET)
        task = asyncio.create_task(app.serve(startup_fd))
        try:
            reader, writer = await asyncio.wait_for(
                connected.get(), 3 if startup_seconds is None else startup_seconds
            )
            record.admit_hello((await header(reader)).decode())
            yield Peer(reader, writer, task, value, streams)
            if not task.done():
                peer = Peer(reader, writer, task, value, streams)
                await peer.send("shutdown")
            if not task.cancelled():
                await asyncio.wait_for(asyncio.shield(task), 3)
        finally:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            for writer in writers:
                writer.close()
                await writer.wait_closed()
            server.close()
            stream_server.close()
            await server.wait_closed()
            await stream_server.wait_closed()


async def test_exact_payload_original_caller_and_setup_projection() -> None:
    """The public handler receives the original caller and exact UTF-8 body."""
    observed: list[ApplicationStartup] = []
    closed = asyncio.Event()

    @asynccontextmanager
    async def setup(value: ApplicationStartup) -> AsyncGenerator[None]:
        observed.append(value)
        try:
            yield
        finally:
            closed.set()

    async def handler(call: Invocation) -> dict[str, JsonValue]:
        assert call.raw_payload == b'{ "input" : "hello" }'
        assert call.context.export()["caller_id"] == "client:synthetic-private"
        modified = call.context.export()
        modified["caller_id"] = "changed"
        assert call.context.export()["caller_id"] == "client:synthetic-private"
        assert "synthetic-private" not in repr(call)
        return {"ok": True}

    app = CapabilityApp(setup=setup)
    app.unary("example", handler)
    async with running(app) as peer:
        assert observed[0].node_id == "node" and observed[0].host_id == "host"
        assert observed[0].configuration is None and observed[0].serve_host is None
        assert "aaaa" not in repr(observed[0])
        for call_id in ["call-1", "call-2"]:
            await peer.invoke(call_id)
            value, body = await peer.receive()
            assert value["error"] is None and json.loads(body) == {"ok": True}
            await peer.health()
    assert closed.is_set()


async def test_wrong_binding_is_refused_before_handler() -> None:
    """Valid native metadata with a different signed target cannot run behavior."""
    entered = False

    async def handler(_call: Invocation) -> dict[str, JsonValue]:
        nonlocal entered
        entered = True
        return {}

    app = CapabilityApp()
    app.unary("example", handler)
    async with running(app) as peer:
        await peer.invoke(wrong_revision=True)
        value, body = await peer.receive()
        assert value["error"] == "invalid_payload" and body == b"" and not entered


@pytest.mark.parametrize("seconds", [None, 0.1])
async def test_repeated_cancel_waits_for_cleanup_and_allows_next_request(
    seconds: float | None,
) -> None:
    """Cancellation cannot interrupt cleanup, block health, or poison the next call."""
    entered, cleanup, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def handler(call: Invocation) -> dict[str, JsonValue]:
        if call.call_id == "call-2":
            return {"next": True}
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            cleanup.set()
            await release.wait()
        return {}

    app = CapabilityApp()
    app.unary("example", handler)
    async with running(app) as peer:
        await peer.invoke(seconds=seconds)
        await entered.wait()
        await peer.send("cancel", call_id="call-1")
        await cleanup.wait()
        await peer.send("cancel", call_id="call-1")
        if seconds is not None:
            # The original generation timer must be disarmed before cleanup;
            # its expiry cannot cancel teardown again or publish a result.
            await asyncio.sleep(0.15)
        await peer.health()
        release.set()
        value, body = await peer.receive()
        assert value["error"] == "cancelled" and body == b""
        await peer.invoke("call-2")
        value, body = await peer.receive()
        assert value["error"] is None and json.loads(body) == {"next": True}


async def test_repeated_serve_cancellation_drains_application_setup() -> None:
    """Repeated cancellation retains ownership through application cleanup."""
    cleaning, release = asyncio.Event(), asyncio.Event()

    @asynccontextmanager
    async def setup(_value: ApplicationStartup) -> AsyncGenerator[None]:
        try:
            yield
        finally:
            cleaning.set()
            await release.wait()

    async def handler(_call: Invocation) -> dict[str, JsonValue]:
        return {}

    app = CapabilityApp(setup=setup)
    app.unary("example", handler)
    async with running(app) as peer:
        peer.app_task.cancel()
        await cleaning.wait()
        peer.app_task.cancel()
        await asyncio.sleep(0)
        assert not peer.app_task.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await peer.app_task


@pytest.mark.parametrize(
    "mode", ["server_streaming", "client_streaming", "bidirectional"]
)
async def test_stream_media_halfclose_and_terminal_after_cleanup(mode: Mode) -> None:
    """The public iterator keeps separate media and delays terminal/end until closed."""
    cleaning, release = asyncio.Event(), asyncio.Event()

    async def handler(
        _call: Invocation, inputs: AsyncIterator[InputFrame]
    ) -> AsyncGenerator[OutputFrame]:
        try:
            if mode != "server_streaming":
                observed = [frame async for frame in inputs]
                assert [f.projection["kind"] for f in observed] == [
                    "started",
                    "chunk",
                    "completed",
                ]
                assert observed[1].media == b"\x00\xff\x01"
            if mode != "client_streaming":
                yield OutputFrame("chunk", {"output": "hello"})
            yield OutputFrame("completed", {"output": "hello"})
        finally:
            cleaning.set()
            await release.wait()

    app = CapabilityApp()
    app.stream("example", handler)
    async with running(app, mode) as peer:
        await peer.invoke()
        reader, writer = await asyncio.wait_for(peer.streams.get(), 3)
        hello = _OBJECT.validate_json(await header(reader))
        assert (
            hello["protocol"] == 6
            and hello["call_id"] == "call-1"
            and hello["token"] == "a" * 64
        )
        if mode != "server_streaming":
            for sequence, kind in enumerate(["started", "chunk", "completed"]):
                frame: dict[str, JsonValue] = {
                    "call_id": "call-1",
                    "direction": "caller_to_provider",
                    "sequence": sequence,
                    "kind": kind,
                }
                media = b""
                if kind == "chunk":
                    media = b"\x00\xff\x01"
                    frame.update(
                        payload={"input": "audio"},
                        media={
                            "kind": "inline",
                            "media_type": "audio/pcm",
                        },
                    )
                writer.write(
                    native.encode_transport_v2_packet(document(frame).decode(), media)
                )
            await writer.drain()
        if mode != "client_streaming":
            chunk = _OBJECT.validate_json(await header(reader))
            assert _OBJECT.validate_python(chunk["frame"])["kind"] == "chunk"
        await cleaning.wait()
        await peer.health()
        release.set()
        terminal = _OBJECT.validate_json(await header(reader))
        end = _OBJECT.validate_json(await header(reader))
        assert (
            _OBJECT.validate_python(terminal["frame"])["kind"] == "completed"
            and _OBJECT.validate_python(end["frame"])["kind"] == "end"
        )
        value, body = await peer.receive()
        assert value["error"] is None and json.loads(body) == {}


@pytest.mark.parametrize(
    "mode", ["server_streaming", "client_streaming", "bidirectional"]
)
@pytest.mark.parametrize("kind", ["failed", "cancelled"])
async def test_declared_stream_failure_waits_for_cleanup_and_allows_reuse(
    mode: Mode, kind: Literal["failed", "cancelled"]
) -> None:
    """Actual native terminals stay sanitized and publish only after cleanup."""
    cleaning, release = asyncio.Event(), asyncio.Event()

    async def handler(
        call: Invocation, inputs: AsyncIterator[InputFrame]
    ) -> AsyncGenerator[OutputFrame]:
        if mode != "server_streaming":
            assert [frame.projection["kind"] async for frame in inputs] == [
                "started",
                "completed",
            ]
        if call.call_id == "call-2":
            yield OutputFrame("completed", {"output": "next"})
            return
        try:
            yield OutputFrame(
                kind, error="provider_error" if kind == "failed" else "cancelled"
            )
        finally:
            cleaning.set()
            await release.wait()

    app = CapabilityApp()
    app.stream("example", handler)
    async with running(app, mode) as peer:
        for call_id in ["call-1", "call-2"]:
            await peer.invoke(call_id)
            reader, writer = await asyncio.wait_for(peer.streams.get(), 3)
            hello = _OBJECT.validate_json(await header(reader))
            assert hello["call_id"] == call_id
            if mode != "server_streaming":
                for sequence, input_kind in enumerate(["started", "completed"]):
                    writer.write(
                        native.encode_transport_v2_packet(
                            document(
                                {
                                    "call_id": call_id,
                                    "direction": "caller_to_provider",
                                    "sequence": sequence,
                                    "kind": input_kind,
                                }
                            ).decode(),
                            b"",
                        )
                    )
                await writer.drain()
            pending = asyncio.create_task(header(reader))
            if call_id == "call-1":
                await asyncio.wait_for(cleaning.wait(), 3)
                await peer.health()
                assert not pending.done()
                release.set()
            terminal = _OBJECT.validate_python(
                _OBJECT.validate_json(await asyncio.wait_for(pending, 3))["frame"]
            )
            if call_id == "call-1":
                assert terminal["kind"] == kind
                assert terminal["error"] == {
                    "code": "provider_error" if kind == "failed" else "cancelled",
                    "message": "",
                }
            else:
                assert terminal["kind"] == "completed"
                assert terminal["payload"] == {"output": "next"}
            end = _OBJECT.validate_json(await header(reader))
            assert _OBJECT.validate_python(end["frame"])["kind"] == "end"
            value, body = await peer.receive()
            assert value["error"] is None and json.loads(body) == {}
        await peer.health()


async def test_timeout_waits_for_handler_cleanup() -> None:
    """An explicit finite generation budget terminates with a sanitized timeout."""
    closed = asyncio.Event()

    async def handler(_call: Invocation) -> dict[str, JsonValue]:
        try:
            await asyncio.Event().wait()
        finally:
            closed.set()
        return {}

    app = CapabilityApp()
    app.unary("example", handler)
    async with running(app) as peer:
        await peer.invoke(seconds=0.03)
        value, body = await peer.receive()
        assert value["error"] == "timeout" and not body and closed.is_set()


async def test_backend_errors_are_sanitized() -> None:
    """Backend text never reaches the control response or retained diagnostics."""

    async def handler(_call: Invocation) -> dict[str, JsonValue]:
        raise RuntimeError("synthetic-do-not-echo-account-or-content")

    app = CapabilityApp()
    app.unary("example", handler)
    async with running(app) as peer:
        await peer.invoke()
        value, body = await peer.receive()
        assert value["error"] == "provider_error" and not body
        assert "synthetic-do-not-echo" not in document(value).decode()


async def test_uncapped_generation_remains_healthy_past_thirty_seconds() -> None:
    """Explicit null survives the former thirty-second generation convention."""
    entered, release = asyncio.Event(), asyncio.Event()

    async def handler(_call: Invocation) -> dict[str, JsonValue]:
        entered.set()
        await release.wait()
        return {"ok": True}

    app = CapabilityApp()
    app.unary("example", handler)
    async with running(app) as peer:
        await peer.invoke()
        await entered.wait()
        for _ in range(31):
            # The synthetic owner honors the signed one-second health cadence;
            # model output remains completely silent for the entire interval.
            await asyncio.sleep(1)
            await peer.health()
        release.set()
        value, body = await peer.receive()
        assert value["error"] is None and json.loads(body) == {"ok": True}


async def test_signed_concurrent_roots_cancel_and_clean_up_independently() -> None:
    """One cancelled root's cleanup cannot withdraw another admitted live root."""
    entered = {name: asyncio.Event() for name in ["call-1", "call-2"]}
    cleaning, release, second = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def handler(call: Invocation) -> dict[str, JsonValue]:
        if call.call_id == "call-3":
            return {"next": True}
        entered[call.call_id].set()
        if call.call_id == "call-2":
            await second.wait()
            return {"second": True}
        try:
            await asyncio.Event().wait()
        finally:
            cleaning.set()
            await release.wait()
        return {}

    app = CapabilityApp()
    app.unary("example", handler)
    async with running(app, concurrency=2) as peer:
        await peer.invoke("call-1")
        await entered["call-1"].wait()
        await peer.invoke("call-2")
        await entered["call-2"].wait()
        await peer.send("cancel", call_id="call-1")
        await cleaning.wait()
        await peer.send("cancel", call_id="call-1")
        await peer.health()
        second.set()
        value, body = await peer.receive()
        assert value["call_id"] == "call-2" and value["error"] is None
        assert json.loads(body) == {"second": True}
        release.set()
        value, body = await peer.receive()
        assert value["call_id"] == "call-1" and value["error"] == "cancelled"
        assert body == b""
        await peer.invoke("call-3")
        value, body = await peer.receive()
        assert value["error"] is None and json.loads(body) == {"next": True}


async def test_late_cancel_cannot_interrupt_backpressured_result_publication() -> None:
    """Actual socket backpressure and late cancellation preserve framing and reuse."""
    content = "x" * 8_388_608

    async def handler(call: Invocation) -> dict[str, JsonValue]:
        return {"output": content if call.call_id == "call-1" else "next"}

    app = CapabilityApp()
    app.unary("example", handler)
    async with running(app) as peer:
        await peer.invoke()
        # Consuming only the header leaves a body far larger than Unix socket
        # buffers blocked in publication after handler/resources have completed.
        raw = await header(peer.reader)
        value = _OBJECT.validate_json(raw)
        assert value["call_id"] == "call-1" and value["error"] is None
        await peer.send("cancel", call_id="call-1")
        await peer.send("cancel", call_id="call-1")
        await asyncio.sleep(0.03)
        body = await peer.reader.readexactly(native.call_v2_payload_size(raw.decode()))
        _, payload = native.decode_call_v2_frame(
            len(raw).to_bytes(4, "big") + raw + body
        )
        assert json.loads(payload) == {"output": content}
        await peer.health()
        await peer.invoke("call-2")
        value, body = await peer.receive()
        assert value["error"] is None and json.loads(body) == {"output": "next"}


async def test_late_cancel_after_collection_cannot_withdraw_another_root() -> None:
    """A completed call's in-flight cancellation is an idempotent no-op."""
    entered, release = asyncio.Event(), asyncio.Event()

    async def handler(call: Invocation) -> dict[str, JsonValue]:
        if call.call_id == "call-2":
            entered.set()
            await release.wait()
        return {"output": call.call_id}

    app = CapabilityApp()
    app.unary("example", handler)
    async with running(app, concurrency=2) as peer:
        await peer.invoke("call-1")
        value, _ = await peer.receive()
        assert value["error"] is None
        await peer.invoke("call-2")
        await entered.wait()
        await peer.send("cancel", call_id="call-1")
        await peer.health()
        release.set()
        value, body = await peer.receive()
        assert value["call_id"] == "call-2" and value["error"] is None
        assert json.loads(body) == {"output": "call-2"}


async def test_distinct_versions_dispatch_their_signed_modes() -> None:
    """The same ID can expose independently admitted unary and stream versions."""
    observed: list[str] = []

    async def unary(call: Invocation) -> dict[str, JsonValue]:
        observed.append(call.version)
        return {"unary": True}

    async def stream(
        call: Invocation, _inputs: AsyncIterator[InputFrame]
    ) -> AsyncGenerator[OutputFrame]:
        observed.append(call.version)
        yield OutputFrame("completed", {"output": "version two"})

    app = CapabilityApp()
    app.unary("example", unary, version="1.0.0")
    app.stream("example", stream, version="2.0.0")
    async with running(
        app, variants=(("1.0.0", "unary"), ("2.0.0", "server_streaming"))
    ) as peer:
        await peer.invoke(version="1.0.0")
        response, body = await peer.receive()
        assert response["error"] is None and json.loads(body) == {"unary": True}
        await peer.invoke("call-2", version="2.0.0")
        reader, _writer = await asyncio.wait_for(peer.streams.get(), 3)
        await header(reader)
        for kind in ("completed", "end"):
            raw = await header(reader)
            assert (
                _OBJECT.validate_python(_OBJECT.validate_json(raw)["frame"])["kind"]
                == kind
            )
        response, body = await peer.receive()
        assert response["error"] is None and body == b"{}"
        await peer.invoke("call-3", wrong_version=True)
        response, body = await peer.receive()
        assert response["error"] == "invalid_payload" and not body
        assert observed == ["1.0.0", "2.0.0"]
