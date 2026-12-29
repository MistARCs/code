#!/usr/bin/env python3
"""A tiny stand-in for the Dropbox API v2, for the lab only.

Implements what the MistARCs Dropbox plugin (and OpenDAL's Dropbox service)
use: oauth2/token (refresh_token grant, short-lived tokens), files/upload,
files/download, files/get_metadata, files/delete_v2, files/create_folder_v2,
files/list_folder and files/list_folder/continue (PAGE entries per page, so
continuation is exercised). One server answers for both the API and the
content host. Files live in DATA_DIR under their Dropbox path (case-sensitive,
unlike the real Dropbox): deleting them there simulates lost fragments.

Errors are shaped like Dropbox's: 409 with {"error_summary", "error"} for
route errors, 401 for bad tokens, 400 text for malformed calls.
Every request is logged without tokens or secrets.

POST /__mock/revoke_tokens (no auth) invalidates all access tokens, to test
the refresh on 401. Env: DROPBOX_MOCK_EXPIRES_IN (default 300),
DROPBOX_MOCK_PAGE (default 2), DROPBOX_MOCK_TOKEN_USES (default 0 = no
limit: a token answers 401 expired_access_token after that many requests).

  dropbox-mock.py <port> <data dir> <client_id> <client_secret> <refresh_token> <log file>
"""
import base64, hashlib, json, os, sys, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PORT, DATA, CLIENT_ID, CLIENT_SECRET, REFRESH, LOG = int(sys.argv[1]), *sys.argv[2:7]
EXPIRES_IN = int(os.environ.get("DROPBOX_MOCK_EXPIRES_IN", "300"))
PAGE = int(os.environ.get("DROPBOX_MOCK_PAGE", "2"))
USES = int(os.environ.get("DROPBOX_MOCK_TOKEN_USES", "0"))
DATA = os.path.abspath(DATA)
os.makedirs(DATA, exist_ok=True)
lock = threading.Lock()
tokens = {}   # access token -> [expiry (epoch seconds), requests left or None]
codes = set()  # authorization codes shown to the user
cursors = {}  # cursor -> remaining entries
SECRETS = [CLIENT_SECRET, REFRESH]


def log(line):
    with lock:
        secrets = SECRETS + list(tokens)
    for s in secrets:
        line = line.replace(s, "<SECRET>")
    with lock, open(LOG, "a") as f:
        f.write(time.strftime("%H:%M:%S ") + line + "\n")


class Fail(Exception):
    def __init__(self, code, body):
        self.code, self.body = code, body


def route_error(summary, error):
    """A Dropbox route error: 409 with error_summary and the structured error."""
    return Fail(409, {"error_summary": summary, "error": error})


def lookup_error(tag, what):
    return route_error(f"{tag}/{what}/..", {".tag": tag, tag: {".tag": what}})


def bad_request(text):
    return Fail(400, text)


def local(path, allow_root=False):
    """Dropbox path -> file system path under DATA."""
    if path == "" and allow_root:
        return DATA
    if not isinstance(path, str) or not path.startswith("/") or path.endswith("/"):
        raise bad_request(f'Error in call to API function: request body: path: \'{path}\' did not match pattern \'(/(.|[\\r\\n])*)?\'')
    segments = path[1:].split("/")
    if any(s in ("", ".", "..") for s in segments):
        raise route_error("path/malformed_path/..", {".tag": "path", "path": {".tag": "malformed_path"}})
    return os.path.join(DATA, *segments)


def iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def content_hash(data):
    blocks = b"".join(hashlib.sha256(data[i:i + (4 << 20)]).digest() for i in range(0, len(data), 4 << 20))
    return hashlib.sha256(blocks).hexdigest()


def metadata(fs, display):
    name = display.rsplit("/", 1)[-1]
    common = {"name": name, "path_lower": display.lower(), "path_display": display,
              "id": "id:" + base64.urlsafe_b64encode(hashlib.sha1(display.encode()).digest()[:12]).decode()}
    if os.path.isdir(fs):
        return {".tag": "folder", **common}
    st = os.stat(fs)
    data = open(fs, "rb").read()
    return {".tag": "file", **common, "client_modified": iso(st.st_mtime), "server_modified": iso(st.st_mtime),
            "rev": format(int(st.st_mtime_ns), "x")[-15:].rjust(9, "0"), "size": st.st_size,
            "is_downloadable": True, "content_hash": content_hash(data)}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, code, obj=None, raw=None, headers=()):
        if raw is not None:
            body, ctype = raw, "application/octet-stream"
        elif isinstance(obj, str):
            body, ctype = obj.encode(), "text/plain; charset=utf-8"
        else:
            body, ctype = json.dumps(obj).encode(), "application/json"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)
        return code

    def auth(self):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Bearer "):
            raise bad_request('Error in call to API function: Must provide HTTP header "Authorization" or URL parameter "authorization".')
        with lock:
            state = tokens.get(h[7:])
            used_up = state is not None and state[1] is not None and state[1] <= 0
            if state is not None and state[1] is not None:
                state[1] -= 1
        if state is None:
            raise Fail(401, {"error_summary": "invalid_access_token/..", "error": {".tag": "invalid_access_token"}})
        if state[0] < time.time() or used_up:
            raise Fail(401, {"error_summary": "expired_access_token/..", "error": {".tag": "expired_access_token"}})
        return "ok"

    def json_args(self):
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            raise bad_request('Error in call to API function: Bad HTTP "Content-Type" header. Expecting "application/json".')
        try:
            return json.loads(self.body or b"null")
        except ValueError:
            raise bad_request("Error in call to API function: request body: could not decode input as JSON")

    def header_args(self):
        raw = self.headers.get("Dropbox-API-Arg")
        if raw is None:
            raise bad_request('Error in call to API function: Must provide HTTP header "Dropbox-API-Arg" or URL parameter "arg".')
        if any(ord(c) > 0x7e for c in raw):
            raise bad_request('Error in call to API function: HTTP header "Dropbox-API-Arg": non-ASCII characters must be escaped')
        return json.loads(raw)

    def do_POST(self):
        self.body = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
        url = urlsplit(self.path)
        info, code = "", 500
        try:
            if url.path == "/oauth2/token":
                code, info = self.token()
            elif url.path == "/__mock/revoke_tokens":
                with lock:
                    tokens.clear()
                code = self.reply(200, {})
            else:
                info = "auth=" + self.auth()
                handler = getattr(self, "r_" + url.path.removeprefix("/2/").replace("/", "_"), None)
                if handler is None:
                    raise Fail(404, "Unknown API function")
                code, extra = handler()
                info += " " + extra
        except Fail as f:
            code = self.reply(f.code, f.body)
            if isinstance(f.body, dict):
                info += f" error={f.body.get('error_summary', f.body.get('error'))}"
        log(f"POST {url.path} -> {code} {info} secret_in_url={any(s in self.path for s in SECRETS)}")

    def do_GET(self):
        self.body = b""
        url = urlsplit(self.path)
        if url.path == "/oauth2/authorize":
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            if q.get("client_id") != CLIENT_ID or q.get("response_type") != "code" or q.get("token_access_type") != "offline":
                log("GET /oauth2/authorize -> 400")
                return self.reply(400, "invalid request")
            code = "mock-code-" + uuid.uuid4().hex
            with lock:
                codes.add(code)
            log("GET /oauth2/authorize -> 200")
            return self.reply(200, code)
        log(f"GET {url.path} -> 405")
        self.reply(405, "Method not allowed")

    def token(self):
        if not self.headers.get("Content-Type", "").startswith("application/x-www-form-urlencoded"):
            raise bad_request("expected application/x-www-form-urlencoded")
        q = {k: v[0] for k, v in parse_qs(self.body.decode(), keep_blank_values=True).items()}
        cid, csecret = q.get("client_id"), q.get("client_secret")
        basic = self.headers.get("Authorization", "")
        if basic.startswith("Basic "):
            cid, _, csecret = base64.b64decode(basic[6:]).decode().partition(":")
        if q.get("grant_type") == "authorization_code":
            if cid != CLIENT_ID or csecret != CLIENT_SECRET:
                raise Fail(400, {"error": "invalid_client", "error_description": "Invalid client_id or client_secret"})
            with lock:
                known = q.get("code") in codes
                codes.discard(q.get("code"))
            if not known:
                raise Fail(400, {"error": "invalid_grant", "error_description": "code doesn't exist or has expired"})
            tok = "sl.mock-" + uuid.uuid4().hex
            with lock:
                tokens[tok] = [time.time() + EXPIRES_IN, USES or None]
            return self.reply(200, {"access_token": tok, "token_type": "bearer", "expires_in": EXPIRES_IN, "refresh_token": REFRESH}), "grant=authorization_code"
        if q.get("grant_type") != "refresh_token":
            raise Fail(400, {"error": "unsupported_grant_type", "error_description": "grant_type must be refresh_token"})
        if cid != CLIENT_ID or csecret != CLIENT_SECRET:
            raise Fail(400, {"error": "invalid_client", "error_description": "Invalid client_id or client_secret"})
        if q.get("refresh_token") != REFRESH:
            raise Fail(400, {"error": "invalid_grant", "error_description": "refresh token is invalid or revoked"})
        tok = "sl.mock-" + uuid.uuid4().hex
        with lock:
            tokens[tok] = [time.time() + EXPIRES_IN, USES or None]
        return self.reply(200, {"access_token": tok, "token_type": "bearer", "expires_in": EXPIRES_IN}), "grant=refresh_token client_ok=True"

    # content endpoints

    def r_files_upload(self):
        args = self.header_args()
        ctype = self.headers.get("Content-Type", "")
        if ctype.split(";")[0].strip() not in ("application/octet-stream", "text/plain"):
            raise bad_request('Error in call to API function "files/upload": Bad HTTP "Content-Type" header: expecting "application/octet-stream".')
        path, fs = args.get("path"), local(args.get("path"))
        mode = args.get("mode", "add")
        mode = mode.get(".tag") if isinstance(mode, dict) else mode
        if os.path.isdir(fs):
            raise route_error("path/conflict/folder/..", {".tag": "path", "reason": {".tag": "conflict", "conflict": {".tag": "folder"}}})
        if os.path.exists(fs) and mode == "add" and not args.get("autorename"):
            raise route_error("path/conflict/file/..", {".tag": "path", "reason": {".tag": "conflict", "conflict": {".tag": "file"}}})
        parent = os.path.dirname(fs)
        probe = parent
        while probe != DATA and not os.path.exists(probe):
            probe = os.path.dirname(probe)
        if os.path.isfile(probe):
            raise route_error("path/conflict/file/..", {".tag": "path", "reason": {".tag": "conflict", "conflict": {".tag": "file"}}})
        os.makedirs(parent, exist_ok=True)
        tmp = f"{fs}.part-{uuid.uuid4().hex}"
        with open(tmp, "wb") as f:
            f.write(self.body)
        os.replace(tmp, fs)
        return self.reply(200, metadata(fs, path)), f"path={path} mode={mode} bytes={len(self.body)}"

    def r_files_download(self):
        args = self.header_args()
        ctype = self.headers.get("Content-Type", "")
        if ctype and ctype.split(";")[0].strip() not in ("text/plain", "application/octet-stream"):
            raise bad_request(f'Error in call to API function "files/download": Bad HTTP "Content-Type" header: "{ctype}".')
        path, fs = args.get("path"), local(args.get("path"))
        if not os.path.exists(fs):
            raise lookup_error("path", "not_found")
        if os.path.isdir(fs):
            raise lookup_error("path", "not_file")
        data = open(fs, "rb").read()
        meta = json.dumps(metadata(fs, path), ensure_ascii=True)
        return self.reply(200, raw=data, headers=[("Dropbox-API-Result", meta)]), f"path={path} bytes={len(data)}"

    # RPC endpoints

    def r_files_get_metadata(self):
        args = self.json_args()
        path = args.get("path")
        if path == "":
            raise bad_request('Error in call to API function "files/get_metadata": request body: path: The root folder is unsupported.')
        fs = local(path)
        if not os.path.exists(fs):
            raise lookup_error("path", "not_found")
        return self.reply(200, metadata(fs, path)), f"path={path}"

    def r_files_delete_v2(self):
        args = self.json_args()
        path, fs = args.get("path"), local(args.get("path"))
        if not os.path.exists(fs):
            raise lookup_error("path_lookup", "not_found")
        meta = metadata(fs, path)
        if os.path.isdir(fs):
            for d, subdirs, files in os.walk(fs, topdown=False):
                for n in files:
                    os.remove(os.path.join(d, n))
                os.rmdir(d)
        else:
            os.remove(fs)
        return self.reply(200, {"metadata": meta}), f"path={path}"

    def r_files_create_folder_v2(self):
        args = self.json_args()
        path, fs = args.get("path"), local(args.get("path"))
        if os.path.exists(fs):
            kind = "folder" if os.path.isdir(fs) else "file"
            raise route_error(f"path/conflict/{kind}/..", {".tag": "path", "path": {".tag": "conflict", "conflict": {".tag": kind}}})
        os.makedirs(fs)
        return self.reply(200, {"metadata": metadata(fs, path)}), f"path={path}"

    def r_files_list_folder(self):
        args = self.json_args()
        path = args.get("path")
        fs = local(path, allow_root=True)
        limit = int(args.get("limit", 2000))
        if not 1 <= limit <= 2000:
            raise bad_request('Error in call to API function "files/list_folder": request body: limit: out of range')
        if not os.path.exists(fs):
            raise lookup_error("path", "not_found")
        if not os.path.isdir(fs):
            raise lookup_error("path", "not_folder")
        entries = []
        if args.get("recursive"):
            for d, subdirs, files in os.walk(fs):
                subdirs.sort()
                rel = os.path.relpath(d, DATA).replace(os.sep, "/")
                base = "" if rel == "." else "/" + rel
                entries += [(os.path.join(d, n), f"{base}/{n}") for n in sorted(subdirs + files) if ".part-" not in n]
        else:
            entries = [(os.path.join(fs, n), f"{path}/{n}") for n in sorted(os.listdir(fs)) if ".part-" not in n]
        return self.page([metadata(f, p) for f, p in entries], min(limit, PAGE)), f"path={path or '<root>'} entries={len(entries)}"

    def r_files_list_folder_continue(self):
        args = self.json_args()
        with lock:
            state = cursors.pop(args.get("cursor"), None)
        if state is None:
            raise route_error("reset/..", {".tag": "reset"})
        rest, size = state
        return self.page(rest, size), f"remaining={len(rest)}"

    def page(self, entries, size):
        now, rest = entries[:size], entries[size:]
        cursor = "AAH" + uuid.uuid4().hex
        with lock:
            cursors[cursor] = (rest, size)
        return self.reply(200, {"entries": now, "cursor": cursor, "has_more": bool(rest)})


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
