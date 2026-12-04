"""Actual public invocation lifecycle and optional private metadata framing."""

import asyncio
import importlib
import importlib.metadata
import json
from typing import Protocol, cast

import pytest
from pydantic import JsonValue, TypeAdapter
from test_application import document, header, running

from skulk_capability_sdk.application import CapabilityApp, Invocation
from skulk_capability_sdk.discovery import DiscoveryError
from tools.check_discovery_profile import Native


class DiscoveryNative(Native, Protocol):
    """Actual separately built codec; this peer supplies no production authority."""

    def discovery_socket(self, startup: str) -> str: ...


@pytest.mark.parametrize("fault", ["none", "denied", "corrupt", "trailing"])
@pytest.mark.requires_discovery_v1
async def test_scoped_discovery_owns_exact_parent_and_one_complete_response(
    fault: str,
) -> None:
    """The real SDK app authenticates replies and never emits caller replacements."""
    assert importlib.metadata.version("skulk-capability-kernel") in {
        "0.7.0rc7",
        "0.7.0",
        "0.7.1",
        "0.7.2",
    }
    native = cast(DiscoveryNative, importlib.import_module("_skulk_capability_kernel"))
    app = CapabilityApp()
    observed: list[dict[str, JsonValue]] = []
    owned: set[asyncio.Task[None]] = set()
    outcomes: list[str] = []

    async def handler(call: Invocation) -> dict[str, JsonValue]:
        assert call.context.export()["caller_id"] == "client:synthetic-private"
        try:
            directory = await call.discover()
            assert directory.offers == ()
            outcomes.append("complete")
            # A fresh query uses its own increasing sequence, without a child
            # effect or an ambient root credential introduced by the app.
            directory = await call.discover()
            assert directory.offers == ()
        except DiscoveryError as error:
            outcomes.append(error.code)
        return {"ok": True}

    app.unary("example", handler)
    async with running(app) as peer:
        startup = document(peer.startup).decode()

        async def serve(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            try:
                metadata = await header(reader)
                if writer.can_write_eof():
                    assert await reader.read(1) == b""
                query = TypeAdapter(dict[str, JsonValue]).validate_json(
                    native.admit_discovery_request(
                        startup, len(metadata).to_bytes(4, "big") + metadata
                    )
                )
                assert set(query) == {
                    "parent_call_id",
                    "parent_scope_id",
                    "parent_request_sha256",
                    "request_id",
                }
                assert query["parent_call_id"] == "c" * 64
                observed.append(query)
                response = native.discovery_reply(
                    startup,
                    metadata.decode(),
                    b"" if fault == "denied" else b"[]",
                    "denied" if fault == "denied" else None,
                )
                if fault == "corrupt":
                    response = response[:-1] + b"}"
                if fault == "trailing":
                    response += b"x"
                writer.write(response)
                await writer.drain()
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            task = asyncio.create_task(serve(reader, writer))
            owned.add(task)

        from skulk_capability_sdk._local_ipc import start_local_server

        server = await start_local_server(accept, native.discovery_socket(startup))
        try:
            context = await peer.invoke("c" * 64)
            async with asyncio.timeout(5):
                if fault in ("corrupt", "trailing"):
                    # An interrupted/invalid observation conservatively retires
                    # its source parent; no successful result may cross it.
                    value, _ = await peer.receive()
                    assert value["error"] is not None
                else:
                    value, body = await peer.receive()
                    assert value["error"] is None and json.loads(body) == {"ok": True}
            assert outcomes == [
                {"none": "complete", "denied": "denied"}.get(fault, "invalid_directory")
            ]
            for query in observed:
                assert query["parent_scope_id"] == context["scope_id"]
                assert query["parent_request_sha256"] == context["request_sha256"]
            assert [int(str(q["request_id"]), 16) for q in observed] == (
                [1, 2] if fault == "none" else [1]
            )
        finally:
            server.close()
            server.close_clients()
            await server.wait_closed()
            await asyncio.gather(*owned)


@pytest.mark.pre_discovery_v1
async def test_old_native_cohort_reports_unsupported_before_socket_access() -> None:
    """Existing applications keep their issued ABI and cannot guess another endpoint."""
    assert importlib.metadata.version("skulk-capability-kernel") not in {
        "0.7.0rc7",
        "0.7.0",
        "0.7.1",
        "0.7.2",
    }
    app = CapabilityApp()

    async def handler(call: Invocation) -> dict[str, JsonValue]:
        with pytest.raises(DiscoveryError) as error:
            await call.discover()
        assert error.value.code == "unsupported"
        return {"ok": True}

    app.unary("example", handler)
    async with running(app) as peer:
        await peer.invoke("c" * 64)
        value, body = await peer.receive()
        assert value["error"] is None and json.loads(body) == {"ok": True}


@pytest.mark.requires_discovery_v1
async def test_python_cancel_drains_silent_discovery_before_parent_completion() -> None:
    """Repeated parent cancellation owns the new socket without awaiting a reply."""
    native = cast(DiscoveryNative, importlib.import_module("_skulk_capability_kernel"))
    app = CapabilityApp()

    async def handler(call: Invocation) -> dict[str, JsonValue]:
        if call.call_id == "next":
            return {"next": True}
        await call.discover()
        raise AssertionError("Silent discovery unexpectedly completed")

    app.unary("example", handler)
    entered, release = asyncio.Event(), asyncio.Event()
    owned: set[asyncio.Task[None]] = set()
    async with running(app) as peer:
        startup = document(peer.startup).decode()

        async def serve(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            try:
                metadata = await header(reader)
                if writer.can_write_eof():
                    assert await reader.read(1) == b""
                native.admit_discovery_request(
                    startup, len(metadata).to_bytes(4, "big") + metadata
                )
                entered.set()
                await release.wait()
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            owned.add(asyncio.create_task(serve(reader, writer)))

        from skulk_capability_sdk._local_ipc import start_local_server

        server = await start_local_server(accept, native.discovery_socket(startup))
        try:
            await peer.invoke("c" * 64)
            async with asyncio.timeout(5):
                await entered.wait()
                await peer.send("cancel", call_id="c" * 64)
                await peer.send("cancel", call_id="c" * 64)
                frame, body = await peer.receive()
                assert frame["error"] == "cancelled" and body == b""
                assert not release.is_set()
                await peer.health()
                await peer.invoke("next")
                frame, body = await peer.receive()
                assert frame["error"] is None and json.loads(body) == {"next": True}
        finally:
            release.set()
            server.close()
            server.close_clients()
            await server.wait_closed()
            await asyncio.gather(*owned)
