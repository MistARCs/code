#!/usr/bin/env python3
"""TCP relay that logs what kind of SMB messages pass (lab tool).

For every SMB frame from the client: `c2s FD` (encrypted, transform header)
or `c2s FE cmd=N signed=0|1` (plain SMB2, signed or not); likewise `s2c`.
Also logs `plaintext-share-name` when the share name shows up in the clear
(UTF-16, as in a TREE_CONNECT that is not encrypted).

    python3 smb-sniff.py <listen port> <target port> <log file> <share name>
"""
import socket
import sys
import threading

LISTEN, TARGET, LOGF, SHARE = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
log = open(LOGF, "a", buffering=1)
needle = SHARE.encode("utf-16-le")
lock = threading.Lock()


def frames(src, dst, tag):
    buf = b""
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
            buf += data
            while len(buf) >= 4:
                n = int.from_bytes(buf[1:4], "big")
                if len(buf) < 4 + n:
                    break
                msg, buf = buf[4:4 + n], buf[4 + n:]
                with lock:
                    if msg[:4] == b"\xfdSMB":
                        log.write(f"{tag} FD\n")
                    elif msg[:4] == b"\xfeSMB":
                        cmd = int.from_bytes(msg[12:14], "little")
                        signed = 1 if int.from_bytes(msg[16:20], "little") & 0x8 else 0
                        log.write(f"{tag} FE cmd={cmd} signed={signed}\n")
                    if needle in msg:
                        log.write(f"{tag} plaintext-share-name\n")
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", LISTEN))
srv.listen(16)
while True:
    c, _ = srv.accept()
    t = socket.create_connection(("127.0.0.1", TARGET))
    threading.Thread(target=frames, args=(c, t, "c2s"), daemon=True).start()
    threading.Thread(target=frames, args=(t, c, "s2c"), daemon=True).start()
