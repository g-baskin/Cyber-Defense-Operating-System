"""Run a command with a loopback forward to the internal PostgreSQL service (ENG-025B).

The ENG-016 demo deliberately accepts only loopback database URLs. Inside the app container,
PostgreSQL is a separate service on the internal (no-egress) network, so this helper listens on
127.0.0.1:5432 and relays to one fixed internal service name, runs the given command, then exits
with the command's status. It never listens beyond loopback and never relays anywhere else.

Usage (inside the app container)::

    python container_db_forward.py -- python scripts/demo_vertical_slice.py --output /out
"""

from __future__ import annotations

import asyncio
import os
import re
import sys

LISTEN = ("127.0.0.1", 5432)
TARGET_PORT = 5432
MAX_CONNECTIONS = 16
_SERVICE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        writer.close()


async def main(command: list[str]) -> int:
    target = os.environ.get("CDOS_FORWARD_SERVICE", "postgres")
    if not _SERVICE.fullmatch(target):
        print("forward target must be a single internal service name", file=sys.stderr)
        return 2
    slots = asyncio.Semaphore(MAX_CONNECTIONS)

    async def handle(client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter) -> None:
        async with slots:
            try:
                server_r, server_w = await asyncio.wait_for(
                    asyncio.open_connection(target, TARGET_PORT), timeout=5
                )
            except (OSError, TimeoutError):
                client_w.close()
                return
            await asyncio.gather(_pipe(client_r, server_w), _pipe(server_r, client_w))

    server = await asyncio.start_server(handle, *LISTEN)
    async with server:
        process = await asyncio.create_subprocess_exec(*command)
        return await process.wait()


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args or args[0] != "--" or len(args) < 2:
        print("usage: container_db_forward.py -- <command> [args...]", file=sys.stderr)
        sys.exit(2)
    sys.exit(asyncio.run(main(args[1:])))
