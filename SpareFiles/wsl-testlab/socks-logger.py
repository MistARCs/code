#!/usr/bin/env python3
"""Minimal SOCKS5 proxy that logs every connection (lab tool, not for production).

Logs per CONNECT: the SOCKS username (MistARCs sends the node tag when stream
isolation is on, "-" without auth), the address type the client sent (a
`domain` means the client left name resolution to the proxy, i.e. no local DNS
lookup), and the target. Accepts any username/password, like Tor does.

    python3 socks-logger.py [port] [logfile]      (default 1080, stdout)
"""
import asyncio
import datetime
import socket
import sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 1080
LOG = open(sys.argv[2], "a", buffering=1) if len(sys.argv) > 2 else sys.stdout


def log(msg):
    LOG.write(f"{datetime.datetime.now().strftime('%H:%M:%S')} {msg}\n")


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        writer.close()


async def handle(reader, writer):
    user = "-"
    try:
        ver, nmethods = await reader.readexactly(2)
        methods = await reader.readexactly(nmethods)
        if ver != 5:
            return writer.close()
        if 2 in methods:  # username/password offered: take it, to see the tag
            writer.write(b"\x05\x02")
            await writer.drain()
            _, ulen = await reader.readexactly(2)
            user = (await reader.readexactly(ulen)).decode(errors="replace")
            (plen,) = await reader.readexactly(1)
            await reader.readexactly(plen)
            writer.write(b"\x01\x00")
        else:
            writer.write(b"\x05\x00")
        await writer.drain()

        _, cmd, _, atyp = await reader.readexactly(4)
        if atyp == 1:
            host, kind = socket.inet_ntoa(await reader.readexactly(4)), "ipv4"
        elif atyp == 3:
            (n,) = await reader.readexactly(1)
            host, kind = (await reader.readexactly(n)).decode(), "domain"
        elif atyp == 4:
            host, kind = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16)), "ipv6"
        else:
            return writer.close()
        port = int.from_bytes(await reader.readexactly(2), "big")
        if cmd != 1:
            writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return writer.close()

        log(f"user={user} atyp={kind} target={host}:{port}")
        try:
            r2, w2 = await asyncio.open_connection(host, port)
        except OSError as e:
            log(f"  connect failed: {e}")
            writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return writer.close()
        writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()
        await asyncio.gather(pipe(reader, w2), pipe(r2, writer))
    except (asyncio.IncompleteReadError, ConnectionError):
        writer.close()


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", PORT)
    log(f"socks-logger listening on 127.0.0.1:{PORT}")
    async with server:
        await server.serve_forever()


asyncio.run(main())
