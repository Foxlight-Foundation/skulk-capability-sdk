"""Public local IPC module supports framed owner-only endpoint communication."""

import asyncio
import sys
import tempfile
from pathlib import Path

from skulk_capability_sdk.contracts import Health, Shutdown
from skulk_capability_sdk.ipc import open_local_connection, start_local_server
from skulk_capability_sdk.storage import secure_directory
from skulk_capability_sdk.wire import read_message, write_message


async def test_public_ipc_module_exchanges_framed_messages() -> None:
    """Managed children connect over the public IPC facade without private imports."""
    with tempfile.TemporaryDirectory(
        prefix="sdk-ipc-", dir=None if sys.platform == "win32" else "/tmp"
    ) as raw_dir:
        private = Path(raw_dir) / "private"
        secure_directory(private)
        endpoint = private / "control"
        accepted: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = (
            asyncio.get_running_loop().create_future()
        )

        def on_connect(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            accepted.set_result((reader, writer))

        server = await start_local_server(on_connect, endpoint)
        client_writer: asyncio.StreamWriter | None = None
        server_writer: asyncio.StreamWriter | None = None
        try:
            client_reader, client_writer = await open_local_connection(endpoint)
            server_reader, server_writer = await asyncio.wait_for(accepted, timeout=5)
            await write_message(client_writer, Health(nonce="probe", ready=True))
            received = await asyncio.wait_for(read_message(server_reader), timeout=5)
            assert isinstance(received, Health) and received.nonce == "probe"
            await write_message(server_writer, Shutdown())
            reply = await asyncio.wait_for(read_message(client_reader), timeout=5)
            assert isinstance(reply, Shutdown)
        finally:
            for writer in (client_writer, server_writer):
                if writer is not None:
                    writer.close()
                    await writer.wait_closed()
            server.close()
            await server.wait_closed()
