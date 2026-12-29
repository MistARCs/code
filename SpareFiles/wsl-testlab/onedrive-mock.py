#!/usr/bin/env python3
"""A tiny stand-in for Microsoft Graph (OneDrive) and its token endpoint, for the lab only.

Implements what the MistARCs onedrive plugin (and OpenDAL) uses:
  POST .../oauth2/v2.0/token                    refresh_token grant, short-lived tokens
  GET|DELETE /v1.0/me/drive/root:<path>[:]      item metadata / delete
  GET  /v1.0/me/drive/root:<path>:/content      302 to a pre-authenticated /download/ URL
  PUT  /v1.0/me/drive/root:<path>:/content      simple upload (creates missing folders)
  GET  /v1.0/me/drive/root[:<path>:]/children   paged listing (2 per page, @odata.nextLink)
  POST /v1.0/me/drive/root:<path>:/createUploadSession, then PUT /upload/<id> with Content-Range
  POST /v1.0/me/drive/root[:<path>:]/children   create folder
  POST /v1.0/$batch                             JSON batching: up to 20 requests (relative urls)

Point the plugin at it with api_url=http://127.0.0.1:<port>/v1.0 and
token_url=http://127.0.0.1:<port>/common/oauth2/v2.0/token. Files live under
DATA_DIR by path: deleting them there simulates lost fragments. Pre-authenticated
URLs refuse an Authorization header, as Graph may. Every request is logged
without tokens (auth=yes/no says whether a bearer token came along).
Use "-" as client secret for a public client (no secret expected).

  onedrive-mock.py <port> <data dir> <client_id> <client_secret> <refresh_token> <log file>
"""
import hashlib, json, os, secrets, shutil, sys, threading, time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

PORT, DATA, CLIENT_ID, CLIENT_SECRET, REFRESH, LOG = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
TOKEN_LIFETIME = 300
PAGE_SIZE = 2
API = "/v1.0/me/drive/root"
os.makedirs(DATA, exist_ok=True)
lock = threading.Lock()
access = {}  # access token -> expiry (epoch seconds)
refresh = {REFRESH}  # valid refresh tokens (old ones stay valid, as usual with Microsoft)
devices = {}  # device code -> [user code, approved]
downloads = {}  # pre-auth id -> (path, expiry)
uploads = {}  # session id -> {"path", "total", "data", "expiry"}


def log(line):
    with lock, open(LOG, "a") as f:
        f.write(f"{time.strftime('%H:%M:%S')} {line}\n")


def disk(path):
    """Drive path (/a/b) -> file under DATA; None if it tries to escape."""
    parts = [p for p in path.split("/") if p]
    if any(p in (".", "..") or "\\" in p for p in parts):
        return None
    return os.path.join(DATA, *parts)


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def item(path):
    p = disk(path)
    st = os.stat(p)
    parent = path.rsplit("/", 1)[0]
    meta = {
        "id": hashlib.sha1(path.encode()).hexdigest()[:16].upper(),
        "name": os.path.basename(path) or "root",
        "eTag": f'"{{{hashlib.sha1(f"{path}{st.st_mtime_ns}{st.st_size}".encode()).hexdigest()[:32]}}},1"',
        "lastModifiedDateTime": iso(st.st_mtime),
        "size": st.st_size if os.path.isfile(p) else 0,
        "parentReference": {"driveId": "MOCKDRIVE", "driveType": "personal", "id": hashlib.sha1(parent.encode()).hexdigest()[:16].upper(),
                            "path": "/drive/root:" + parent},
    }
    if os.path.isdir(p):
        meta["folder"] = {"childCount": len(os.listdir(p))}
    else:
        meta["file"] = {"mimeType": "application/octet-stream"}
    return meta


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, code, obj=None, raw=None, headers=()):
        body = raw if raw is not None else (json.dumps(obj).encode() if obj is not None else b"")
        self.send_response(code)
        if raw is not None:
            self.send_header("Content-Type", "application/octet-stream")
        elif obj is not None:
            self.send_header("Content-Type", "application/json")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.status = code

    def error(self, code, gcode, msg):
        self.reply(code, {"error": {"code": gcode, "message": msg, "innerError": {"date": iso(time.time())}}})

    def base(self):
        return f"http://{self.headers.get('Host', f'127.0.0.1:{PORT}')}"

    def authorized(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self.error(401, "InvalidAuthenticationToken", "Access token is empty.")
            return False
        with lock:
            exp = access.get(auth[7:])
        if exp is None or exp < time.time():
            self.error(401, "InvalidAuthenticationToken", "Lifetime validation failed, the token is expired.")
            return False
        return True

    def handle_any(self, method):
        n = int(self.headers.get("Content-Length", "0") or 0)
        self.body = self.rfile.read(n) if n else b""
        self.status = 0
        url = urlsplit(self.path)
        path = url.path
        shown = path
        try:
            if path.endswith("/oauth2/v2.0/token") and method == "POST":
                self.token()
            elif path.endswith("/oauth2/v2.0/devicecode") and method == "POST":
                self.devicecode()
            elif path == "/devicelogin":
                self.devicelogin(parse_qs(url.query))
            elif path.startswith("/download/"):
                shown = "/download/<PREAUTH>"
                self.download(method, path[len("/download/"):])
            elif path.startswith("/upload/"):
                shown = "/upload/<PREAUTH>"
                self.upload(method, path[len("/upload/"):])
            elif path == "/v1.0/$batch" and method == "POST":
                if self.authorized():
                    self.batch()
            elif path == API or path.startswith(API + "/") or path.startswith(API + ":"):
                if self.authorized():
                    self.graph(method, path[len(API):], parse_qs(url.query))
            else:
                self.error(400, "BadRequest", "Invalid version or resource.")
        except Exception as e:  # keep the mock alive, answer like a server error
            if not self.status:
                self.error(500, "generalException", type(e).__name__)
        auth = "yes" if "Authorization" in self.headers else "no"
        log(f"{method} {shown} auth={auth} len={len(self.body)} -> {self.status}")

    # --- token endpoint -------------------------------------------------
    def devicecode(self):
        f = {k: v[0] for k, v in parse_qs(self.body.decode(), keep_blank_values=True).items()}
        if f.get("client_id") != CLIENT_ID:
            return self.reply(400, {"error": "unauthorized_client", "error_description": "AADSTS700016: application not found"})
        if "Files.ReadWrite" not in f.get("scope", "").split() or "offline_access" not in f.get("scope", "").split():
            return self.reply(400, {"error": "invalid_scope", "error_description": "AADSTS70011: invalid scope"})
        device, user = secrets.token_urlsafe(32), secrets.token_hex(4).upper()
        with lock:
            devices[device] = [user, False]
        self.reply(200, {"device_code": device, "user_code": user, "verification_uri": f"http://127.0.0.1:{PORT}/devicelogin",
                         "expires_in": 900, "interval": 1, "message": f"enter {user}"})

    def devicelogin(self, q):
        code = (q.get("code") or [""])[0]
        with lock:
            hit = [d for d, v in devices.items() if v[0] == code]
            for d in hit:
                devices[d][1] = True
        self.reply(200 if hit else 400, {"approved": bool(hit)})

    def token(self):
        f = {k: v[0] for k, v in parse_qs(self.body.decode(), keep_blank_values=True).items()}
        if f.get("grant_type") == "urn:ietf:params:oauth:grant-type:device_code":
            if f.get("client_id") != CLIENT_ID:
                return self.reply(400, {"error": "unauthorized_client", "error_description": "AADSTS700016: application not found"})
            with lock:
                dev = devices.get(f.get("device_code", ""))
                if dev is None:
                    return self.reply(400, {"error": "expired_token", "error_description": "AADSTS70019: code expired"})
                if not dev[1]:
                    return self.reply(400, {"error": "authorization_pending", "error_description": "AADSTS70016: pending"})
                del devices[f["device_code"]]
                at, rt = "EwB" + secrets.token_urlsafe(48), "M.C" + secrets.token_urlsafe(48)
                access[at] = time.time() + TOKEN_LIFETIME
                refresh.add(rt)
            return self.reply(200, {"token_type": "Bearer", "scope": "Files.ReadWrite", "expires_in": TOKEN_LIFETIME,
                                    "access_token": at, "refresh_token": rt})
        if f.get("grant_type") != "refresh_token":
            return self.reply(400, {"error": "unsupported_grant_type", "error_description": "AADSTS70003: grant type not supported"})
        if f.get("client_id") != CLIENT_ID:
            return self.reply(400, {"error": "unauthorized_client", "error_description": "AADSTS700016: application not found"})
        if CLIENT_SECRET == "-":
            if f.get("client_secret"):
                return self.reply(401, {"error": "invalid_client", "error_description": "AADSTS700025: public client, no secret expected"})
        elif f.get("client_secret") != CLIENT_SECRET:
            return self.reply(401, {"error": "invalid_client", "error_description": "AADSTS7000215: invalid client secret"})
        scope = f.get("scope", "").split()
        if "Files.ReadWrite" not in scope or "offline_access" not in scope:
            return self.reply(400, {"error": "invalid_scope", "error_description": "AADSTS70011: invalid scope"})
        with lock:
            if f.get("refresh_token") not in refresh:
                return self.reply(400, {"error": "invalid_grant", "error_description": "AADSTS70000: refresh token invalid or expired"})
            at, rt = "EwB" + secrets.token_urlsafe(48), "M.C" + secrets.token_urlsafe(48)
            access[at] = time.time() + TOKEN_LIFETIME
            refresh.add(rt)
        self.reply(200, {"token_type": "Bearer", "scope": "Files.ReadWrite", "expires_in": TOKEN_LIFETIME,
                         "ext_expires_in": TOKEN_LIFETIME, "access_token": at, "refresh_token": rt})

    # --- pre-authenticated URLs ----------------------------------------
    def download(self, method, did):
        if "Authorization" in self.headers:
            return self.error(401, "InvalidAuthenticationToken", "pre-authenticated URL: no Authorization header allowed")
        with lock:
            entry = downloads.get(did)
        if method != "GET" or entry is None or entry[1] < time.time():
            return self.error(401, "unauthenticated", "invalid or expired download URL")
        p = disk(entry[0])
        if not os.path.isfile(p):
            return self.error(404, "itemNotFound", "The resource could not be found.")
        self.reply(200, raw=open(p, "rb").read())

    def upload(self, method, sid):
        if "Authorization" in self.headers:
            return self.error(401, "InvalidAuthenticationToken", "upload URL: no Authorization header allowed")
        with lock:
            s = uploads.get(sid)
        if s is None or s["expiry"] < time.time():
            return self.error(404, "itemNotFound", "The upload session was not found.")
        if method == "DELETE":
            with lock:
                uploads.pop(sid, None)
            return self.reply(204)
        if method != "PUT":
            return self.error(405, "notSupported", "method not allowed")
        cr = self.headers.get("Content-Range", "")
        try:
            unit, rest = cr.split(" ", 1)
            rng, total = rest.split("/")
            start, end = (int(x) for x in rng.split("-"))
            total = int(total)
            assert unit == "bytes" and end >= start
        except Exception:
            return self.error(400, "invalidRequest", "Invalid Content-Range header")
        if end - start + 1 != len(self.body) or start != len(s["data"]):
            return self.error(416, "invalidRange", "fragment does not continue the upload")
        if s["total"] is None:
            s["total"] = total
        if total != s["total"] or end >= total:
            return self.error(400, "invalidRequest", "inconsistent total size")
        last = end + 1 == total
        if not last and len(self.body) % (320 * 1024):
            return self.error(400, "invalidRequest", "fragment size must be a multiple of 320 KiB")
        s["data"] += self.body
        if not last:
            return self.reply(202, {"expirationDateTime": iso(s["expiry"]), "nextExpectedRanges": [f"{end + 1}-"]})
        existed = self.store(s["path"], bytes(s["data"]))
        with lock:
            uploads.pop(sid, None)
        self.reply(200 if existed else 201, item(s["path"]))

    def store(self, path, data):
        """Writes a file, creating missing folders (as Graph does); True if it replaced one."""
        p = disk(path)
        if os.path.isdir(p):
            raise IsADirectoryError
        existed = os.path.exists(p)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = f"{p}.tmp-{secrets.token_hex(4)}"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, p)
        return existed

    # --- Graph item API -------------------------------------------------
    def graph(self, method, rest, q):
        # rest: "" | "/children" | ":<path>" | ":<path>:" | ":<path>:/<action>"
        if rest in ("", "/children"):
            path, action = "", rest.lstrip("/")
        elif rest.startswith(":"):
            inner = rest[1:]
            path, _, action = inner.partition(":")
            action = action.lstrip("/")
            path = unquote(path).rstrip("/")
        else:
            return self.error(400, "invalidRequest", "Invalid request")
        p = disk(path)
        if p is None:
            return self.error(400, "invalidRequest", "Invalid path")
        if action == "" and method == "GET":
            return self.reply(200, item(path)) if os.path.exists(p) else self.not_found()
        if action == "" and method == "DELETE":
            if not os.path.exists(p) or not path:
                return self.not_found()
            shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
            return self.reply(204)
        if action == "content" and method == "GET":
            if not os.path.isfile(p):
                return self.not_found()
            did = secrets.token_urlsafe(24)
            with lock:
                downloads[did] = (path, time.time() + 60)
            return self.reply(302, headers=[("Location", f"{self.base()}/download/{did}")])
        if action == "content" and method == "PUT":
            if q.get("@microsoft.graph.conflictBehavior", ["fail"])[0] != "replace" and os.path.exists(p):
                return self.error(409, "nameAlreadyExists", "The specified item name already exists.")
            existed = self.store(path, self.body)
            return self.reply(200 if existed else 201, item(path))
        if action == "createUploadSession" and method == "POST":
            req = json.loads(self.body or b"{}").get("item", {})
            if req.get("@microsoft.graph.conflictBehavior", "fail") != "replace" and os.path.exists(p):
                return self.error(409, "nameAlreadyExists", "The specified item name already exists.")
            if req.get("name") not in (None, os.path.basename(path)):
                return self.error(400, "invalidRequest", "name does not match the path")
            sid = secrets.token_urlsafe(24)
            with lock:
                uploads[sid] = {"path": path, "total": None, "data": bytearray(), "expiry": time.time() + 3600}
            return self.reply(200, {"uploadUrl": f"{self.base()}/upload/{sid}", "expirationDateTime": iso(time.time() + 3600),
                                    "nextExpectedRanges": ["0-"]})
        if action == "children" and method == "GET":
            if not os.path.isdir(p):
                return self.not_found()
            names = sorted(os.listdir(p))
            names = [n for n in names if ".tmp-" not in n]
            skip = int(q.get("$skiptoken", ["0"])[0])
            page = {"value": [item(f"{path}/{n}") for n in names[skip:skip + PAGE_SIZE]]}
            if skip + PAGE_SIZE < len(names):
                where = f":{quote(path)}:/children" if path else "/children"
                sel = "&$select=" + quote(q["$select"][0], safe=",") if "$select" in q else ""
                page["@odata.nextLink"] = f"{self.base()}{API}{where}?$skiptoken={skip + PAGE_SIZE}{sel}"
            return self.reply(200, page)
        if action == "children" and method == "POST":
            if not os.path.isdir(p):
                return self.not_found()
            req = json.loads(self.body or b"{}")
            name = req.get("name", "")
            child = f"{path}/{name}"
            if "folder" not in req or disk(child) is None or "/" in name or not name:
                return self.error(400, "invalidRequest", "Invalid folder request")
            created = not os.path.exists(disk(child))
            os.makedirs(disk(child), exist_ok=True)
            return self.reply(201 if created else 200, item(child))
        self.error(400, "invalidRequest", "Unsupported request")

    def not_found(self):
        self.error(404, "itemNotFound", "The resource could not be found.")

    def batch(self):
        """JSON batching as Graph does it: every request answered on its own."""
        try:
            reqs = json.loads(self.body or b"{}")["requests"]
        except Exception:
            return self.error(400, "invalidRequest", "Invalid batch payload format.")
        if len(reqs) > 20:
            return self.error(400, "invalidRequest", "Batch request cannot contain more than 20 requests.")
        out, real = [], self.reply
        for r in reqs:
            got = {}

            def capture(code, obj=None, raw=None, headers=(), got=got):
                got["status"], got["body"] = code, obj
                self.status = code

            self.reply = capture
            try:
                u = urlsplit(r.get("url", ""))
                inner = "/v1.0" + u.path
                self.body = json.dumps(r["body"]).encode() if r.get("body") is not None else b""
                if inner == API or inner.startswith(API + "/") or inner.startswith(API + ":"):
                    self.graph(r.get("method", "GET"), inner[len(API):], parse_qs(u.query))
                else:
                    self.error(400, "BadRequest", "Invalid version or resource.")
            except Exception as e:
                capture(500, {"error": {"code": "generalException", "message": type(e).__name__}})
            finally:
                self.reply = real
            log(f"  batch {r.get('method')} {urlsplit(r.get('url', '')).path} -> {got.get('status')}")
            out.append({"id": r.get("id"), "status": got.get("status", 500), "body": got.get("body")})
        self.reply(200, {"responses": out})

    def do_GET(self):
        self.handle_any("GET")

    def do_PUT(self):
        self.handle_any("PUT")

    def do_POST(self):
        self.handle_any("POST")

    def do_DELETE(self):
        self.handle_any("DELETE")


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
