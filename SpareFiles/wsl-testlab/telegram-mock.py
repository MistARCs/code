#!/usr/bin/env python3
"""A tiny stand-in for the Telegram Bot API, for the lab only.

Implements what MistARCs uses: sendDocument (multipart), getFile (GET query
or POST form), the file download and deleteMessage. Files live in DATA_DIR,
one file per file_id: deleting them there simulates lost fragments.
Every request is logged without the token (path shown as /bot<TOKEN>/...).

  telegram-mock.py <port> <data dir> <token> <log file>
"""
import json, os, sys, threading, uuid
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PORT, DATA, TOKEN, LOG = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
os.makedirs(DATA, exist_ok=True)
lock = threading.Lock()
messages = {}  # message_id -> file_id
next_id = [1]


def log(line):
    with lock, open(LOG, "a") as f:
        f.write(line + "\n")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj=None, raw=None):
        body = raw if raw is not None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream" if raw is not None else "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def fail(self, code, desc):
        self.reply(code, {"ok": False, "error_code": code, "description": desc})

    def route(self, method):
        url = urlsplit(self.path)
        parts = url.path.split("/")
        shown = url.path.replace(TOKEN, "<TOKEN>")
        log(f"{method} {shown} token_in_body={TOKEN.encode() in getattr(self, 'body', b'')}")
        # /bot<token>/<method>  or  /file/bot<token>/<path>
        if len(parts) >= 3 and parts[1] == "file" and parts[2] == "bot" + TOKEN:
            fid = parts[-1].removesuffix(".bin")
            p = os.path.join(DATA, fid)
            if "/" in fid or ".." in fid or not os.path.exists(p):
                return self.fail(404, "Not Found")
            return self.reply(200, raw=open(p, "rb").read())
        if len(parts) != 3 or parts[1] != "bot" + TOKEN:
            return self.fail(401, "Unauthorized")
        return getattr(self, "m_" + parts[2], lambda q: self.fail(404, "Not Found"))(self.params(url))

    def params(self, url):
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        ctype = self.headers.get("Content-Type", "")
        if ctype.startswith("application/x-www-form-urlencoded"):
            q.update({k: v[0] for k, v in parse_qs(self.body.decode()).items()})
        elif ctype.startswith("multipart/form-data"):
            msg = BytesParser().parsebytes(b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + self.body)
            for part in msg.get_payload():
                name = part.get_param("name", header="content-disposition")
                data = part.get_payload(decode=True)
                q[name] = data if part.get_filename() else data.decode()
        return q

    def m_sendDocument(self, q):
        if "document" not in q or "chat_id" not in q:
            return self.fail(400, "Bad Request: document or chat_id missing")
        fid = "BQAC" + uuid.uuid4().hex
        open(os.path.join(DATA, fid), "wb").write(q["document"])
        with lock:
            mid = next_id[0]; next_id[0] += 1; messages[mid] = fid
        self.reply(200, {"ok": True, "result": {"message_id": mid, "document": {"file_id": fid}}})

    def m_getFile(self, q):
        fid = q.get("file_id", "")
        if "/" in fid or ".." in fid or not os.path.exists(os.path.join(DATA, fid)):
            return self.fail(400, "Bad Request: wrong file_id or the file is temporarily unavailable")
        self.reply(200, {"ok": True, "result": {"file_path": f"documents/{fid}.bin"}})

    def m_deleteMessage(self, q):
        with lock:
            fid = messages.pop(int(q.get("message_id", "0")), None)
        if fid is None:
            return self.fail(400, "Bad Request: message to delete not found")
        try:
            os.remove(os.path.join(DATA, fid))
        except FileNotFoundError:
            pass
        self.reply(200, {"ok": True, "result": True})

    def do_GET(self):
        self.body = b""
        self.route("GET")

    def do_POST(self):
        self.body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.route("POST")


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
