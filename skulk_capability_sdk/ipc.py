"""Public local IPC client/server streams (Unix sockets or Win32 named pipes)."""

from ._local_ipc import ClientConnected as ClientConnected
from ._local_ipc import LocalServer as LocalServer
from ._local_ipc import open_local_connection as open_local_connection
from ._local_ipc import start_local_server as start_local_server

__all__ = (
    "ClientConnected",
    "LocalServer",
    "open_local_connection",
    "start_local_server",
)
