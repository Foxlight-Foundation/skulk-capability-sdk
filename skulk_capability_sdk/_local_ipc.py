"""Platform-native private local IPC streams (Unix sockets or Win32 named pipes)."""

import asyncio
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Protocol

type ClientConnected = Callable[
    [asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None] | None
]


class LocalServer(Protocol):
    """Common lifecycle surface for `asyncio.Server` and `PipeServer`."""

    def close(self) -> None: ...
    def close_clients(self) -> None: ...
    async def wait_closed(self) -> None: ...
    async def __aenter__(self) -> object: ...
    async def __aexit__(self, *args: object) -> None: ...


async def open_local_connection(
    endpoint: str | Path, *, limit: int = 65536
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open an async stream to a private local endpoint."""
    if sys.platform == "win32":
        from ._windows_platform import open_local_connection as _win_open

        return await _win_open(endpoint, limit=limit)
    return await asyncio.open_unix_connection(str(endpoint), limit=limit)


async def start_local_server(
    client_connected: ClientConnected, endpoint: str | Path, *, limit: int = 65536
) -> LocalServer:
    """Listen on a private local endpoint."""
    if sys.platform == "win32":
        from ._windows_platform import start_local_server as _win_serve

        return await _win_serve(client_connected, endpoint, limit=limit)
    return await asyncio.start_unix_server(
        client_connected, path=str(endpoint), limit=limit
    )
