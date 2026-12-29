#!/usr/bin/env python3
"""A tiny stand-in for the Google Drive API v3, for the lab only.

Implements what the gdrive plugin uses, shaped like Drive v3:
  POST  /token                                    refresh_token grant (JSON or form), tokens live 300 s
  GET   /drive/v3/files?q=...                      files.list: name =, 'id' in parents, trashed =,
                                                   mimeType = / !=, joined by "and"; orderBy;
                                                   at most 2 results per page (nextPageToken)
  GET   /drive/v3/files/<id>[?alt=media]           files.get (metadata or content)
  POST  /drive/v3/files                            files.create (metadata only, e.g. folders)
  PATCH /drive/v3/files/<id>                       files.update metadata (trashed, name)
  DELETE /drive/v3/files/<id>                      files.delete (permanent)
  POST  /upload/drive/v3/files?uploadType=multipart|media|resumable
  PATCH /upload/drive/v3/files/<id>?uploadType=media|resumable
  PUT   <resumable session URL>                    chunks with Content-Range, 308 + Range until done
  DELETE <resumable session URL>                   cancels the session (499)
  POST  /batch/drive/v3                            batch: multipart/mixed, up to 100 inner calls
The folder tree lives in memory, with the alias `root` for My Drive; file
contents live in DATA_DIR, one file per id: deleting them there simulates
lost fragments (the file is then gone for Drive, too).
Every request is logged without tokens or secrets.

  gdrive-mock.py <port> <data dir> <client_id> <client_secret> <refresh_token> <log file>
"""
import base64, hashlib, json, os, re, sys, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PORT, DATA, CID, CSEC, RTOK, LOG = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
os.makedirs(DATA, exist_ok=True)
FOLDER = "application/vnd.google-apps.folder"
ROOT = "0AMockRootFolderId"
PAGE_MAX = int(os.environ.get("MOCK_PAGE_MAX", "2"))  # small by default: the lab tests paging
lock = threading.RLock()
tokens = {}    # access token -> expiry (epoch seconds)
devices = {}  # device code -> [user code, approved]
codes = {}     # authorization code -> (code_challenge, redirect_uri)
files = {ROOT: {"id": ROOT, "name": "My Drive", "mimeType": FOLDER, "parents": [], "trashed": False,
                "createdTime": 0.0, "modifiedTime": 0.0}}
sessions = {}  # upload_id -> {"meta", "target", "data"}


def log(line):
    with lock, open(LOG, "a") as f:
        f.write(time.strftime("%H:%M:%S ") + line + "\n")


def rfc3339(t):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % int((t % 1) * 1000)


def blob(fid):
    return os.path.join(DATA, fid)


def alive(f):
    """A file whose content was deleted in DATA_DIR is gone."""
    return f["mimeType"] == FOLDER or os.path.exists(blob(f["id"]))


def lookup(fid):
    fid = ROOT if fid == "root" else fid
    with lock:
        f = files.get(fid)
    return f if f is not None and alive(f) else None


def resource(f, fields=None):
    """The file resource; without `fields` only Drive's default fields."""
    full = {"kind": "drive#file", "id": f["id"], "name": f["name"], "mimeType": f["mimeType"],
            "parents": f["parents"], "trashed": f["trashed"],
            "createdTime": rfc3339(f["createdTime"]), "modifiedTime": rfc3339(f["modifiedTime"])}
    if f["mimeType"] != FOLDER:
        full["size"] = str(os.path.getsize(blob(f["id"])))
    if not fields:
        return {k: full[k] for k in ("kind", "id", "name", "mimeType")}
    if fields == "*":
        return full
    wanted = set(re.findall(r"[A-Za-z]+", fields))
    return {k: v for k, v in full.items() if k in wanted}


def split_and(q):
    """Splits a query on ' and ' outside of string literals."""
    terms, cur, i, quoted = [], "", 0, False
    while i < len(q):
        c = q[i]
        if quoted and c == "\\" and i + 1 < len(q):
            cur += q[i:i + 2]; i += 2; continue
        if c == "'":
            quoted = not quoted
        if not quoted and q[i:i + 5].lower() == " and ":
            terms.append(cur.strip()); cur = ""; i += 5; continue
        cur += c; i += 1
    terms.append(cur.strip())
    return [t for t in terms if t]


def multipart_parts(body, boundary):
    """Contents of the parts of a multipart body (binary-safe)."""
    chunks = body.split(b"--" + boundary)
    out = []
    for c in chunks[1:]:
        if c.startswith(b"--"):
            break
        _, sep, content = c.partition(b"\r\n\r\n")
        if not sep:
            return []
        out.append(content[:-2] if content.endswith(b"\r\n") else content)
    return out


def trashed(f):
    """Trashed itself or inside a trashed folder."""
    with lock:
        while f is not None:
            if f["trashed"]:
                return True
            f = files.get(f["parents"][0]) if f["parents"] else None
    return False


LIT = r"'((?:[^'\\]|\\.)*)'"


def unquote(s):
    return re.sub(r"\\(.)", r"\1", s)


def compile_query(q):
    """Returns (predicate, parent ids) or raises ValueError."""
    preds, parents = [], []
    for t in split_and(q):
        if m := re.fullmatch(r"name\s*=\s*" + LIT, t):
            v = unquote(m[1]); preds.append(lambda f, v=v: f["name"] == v)
        elif m := re.fullmatch(LIT + r"\s+in\s+parents", t):
            v = unquote(m[1]); v = ROOT if v == "root" else v; parents.append(v)
            preds.append(lambda f, v=v: v in f["parents"])
        elif m := re.fullmatch(r"trashed\s*=\s*(true|false)", t):
            v = m[1] == "true"; preds.append(lambda f, v=v: trashed(f) == v)
        elif m := re.fullmatch(r"mimeType\s*(=|!=)\s*" + LIT, t):
            v, eq = unquote(m[2]), m[1] == "="
            preds.append(lambda f, v=v, eq=eq: (f["mimeType"] == v) == eq)
        else:
            raise ValueError(t)
    return (lambda f: all(p(f) for p in preds)), parents


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, code, obj=None, raw=None, headers=()):
        body = raw if raw is not None else (b"" if obj is None else json.dumps(obj).encode())
        self.send_response(code)
        if obj is not None or raw is not None:
            self.send_header("Content-Type", "application/octet-stream" if raw is not None else "application/json; charset=UTF-8")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def fail(self, code, message, reason="notFound", status=None):
        err = {"code": code, "message": message, "errors": [{"message": message, "domain": "global", "reason": reason}]}
        if status:
            err["status"] = status
        self.reply(code, {"error": err})

    def not_found(self, fid):
        self.fail(404, f"File not found: {fid}.", "notFound")

    def handle_one(self, method):
        url = urlsplit(self.path)
        self.q = {k: v[0] for k, v in parse_qs(url.query).items()}
        n = int(self.headers.get("Content-Length", "0") or 0)
        self.body = self.rfile.read(n) if n else b""
        auth = self.headers.get("Authorization", "")
        if url.path == "/auth" and method == "GET":
            return self.authorize()
        if url.path == "/device/code" and method == "POST":
            return self.device_code()
        if url.path == "/device" and method == "GET":
            return self.device_login()
        if url.path == "/token":
            log(f"{method} /token grant={self.token_params().get('grant_type', '?')}")
            return self.token() if method == "POST" else self.fail(405, "Method not allowed", "methodNotAllowed")
        tok = auth.removeprefix("Bearer ") if auth.startswith("Bearer ") else None
        with lock:
            exp = tokens.get(tok)
        state = "none" if tok is None else ("ok" if exp and exp > time.time() else "expired/invalid")
        shown = {k: v for k, v in self.q.items() if k not in ("access_token", "key")}
        log(f"{method} {url.path} {json.dumps(shown, sort_keys=True)} auth={state} body={len(self.body)}"
            + (f" range={self.headers.get('Content-Range')}" if self.headers.get("Content-Range") else ""))
        if state != "ok":
            return self.fail(401, "Request had invalid authentication credentials. Expected OAuth 2 access token, "
                             "login cookie or other valid authentication credential.", "authError", "UNAUTHENTICATED")
        if url.path == "/batch/drive/v3" and method == "POST":
            return self.batch()
        p = url.path.rstrip("/").split("/")
        if p[1:4] == ["drive", "v3", "files"]:
            fid = p[4] if len(p) > 4 else None
            if fid is None:
                return {"GET": self.list, "POST": self.create_meta}.get(method, self.bad)()
            return {"GET": self.get, "PATCH": self.update_meta, "DELETE": self.delete}.get(method, self.bad)(fid)
        if p[1:5] == ["upload", "drive", "v3", "files"]:
            fid = p[5] if len(p) > 5 else None
            if "upload_id" in self.q:
                return {"PUT": self.chunk, "POST": self.chunk, "DELETE": self.cancel}.get(method, self.bad)()
            if method in ("POST", "PATCH") and (fid is None) == (method == "POST"):
                return self.upload(fid)
        return self.fail(404, "Not Found", "notFound")

    def bad(self, *_):
        self.fail(405, "Method not allowed", "methodNotAllowed")

    def batch(self):
        """A batch request as Drive answers it: multipart/mixed, one HTTP answer per part."""
        m = re.search(r'boundary="?([^";]+)"?', self.headers.get("Content-Type", ""))
        if not self.headers.get("Content-Type", "").startswith("multipart/mixed") or not m:
            return self.fail(400, "Invalid batch request.", "badRequest")
        parts = []
        for c in self.body.split(b"--" + m.group(1).encode())[1:]:
            if c.startswith(b"--"):
                break
            head, _, inner = c.lstrip(b"\r\n").partition(b"\r\n\r\n")
            cid = next((v.strip().strip(b"<>").decode() for k, _, v in (l.partition(b":") for l in head.split(b"\r\n"))
                        if k.strip().lower() == b"content-id"), None)
            parts.append((cid, inner[:-2] if inner.endswith(b"\r\n") else inner))
        if len(parts) > 100:
            return self.fail(400, "Too many requests in batch.", "badRequest")
        answers, real, saved = [], self.reply, (self.q, self.body)
        for cid, inner in parts:
            got = {}

            def capture(code, obj=None, raw=None, headers=(), got=got):
                got["code"], got["obj"] = code, obj

            self.reply = capture
            try:
                line, _, rest = inner.partition(b"\r\n")
                method, target = line.decode().split(" ")[:2]
                _, _, body = rest.partition(b"\r\n\r\n")
                u = urlsplit(target)
                self.q, self.body = {k: v[0] for k, v in parse_qs(u.query).items()}, body
                p = u.path.rstrip("/").split("/")
                if p[1:4] == ["drive", "v3", "files"] and len(p) > 4:
                    {"GET": self.get, "PATCH": self.update_meta, "DELETE": self.delete}.get(method, self.bad)(p[4])
                else:
                    self.fail(404, "Not Found", "notFound")
            except Exception as e:
                capture(500, {"error": {"code": 500, "message": type(e).__name__}})
            finally:
                self.reply = real
                self.q, self.body = saved
            log(f"  batch {line.decode(errors='replace').split(' HTTP')[0]} -> {got.get('code')}")
            answers.append((cid, got))
        boundary = "batch_" + uuid.uuid4().hex
        out = b""
        for cid, got in answers:
            out += f"--{boundary}\r\nContent-Type: application/http\r\n".encode()
            if cid is not None:
                out += f"Content-ID: <response-{cid}>\r\n".encode()
            body = b"" if got.get("obj") is None else json.dumps(got["obj"]).encode()
            out += f"\r\nHTTP/1.1 {got.get('code', 500)} X\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n".encode() + body + b"\r\n"
        out += f"--{boundary}--\r\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", f"multipart/mixed; boundary={boundary}")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    # ---- OAuth ----
    def token_params(self):
        ctype = self.headers.get("Content-Type", "")
        try:
            if ctype.startswith("application/json"):
                return json.loads(self.body or b"{}")
            return {k: v[0] for k, v in parse_qs(self.body.decode()).items()}
        except ValueError:
            return {}

    def authorize(self):
        """The consent page, answered at once: redirect to the app with a code."""
        q = self.q
        ok = (q.get("client_id") == CID and q.get("response_type") == "code" and q.get("code_challenge_method") == "S256"
              and q.get("redirect_uri", "").startswith("http://127.0.0.1:") and q.get("access_type") == "offline"
              and "drive" in q.get("scope", ""))
        log(f"GET /auth client_ok={q.get('client_id') == CID} ok={ok} scope={q.get('scope')}")
        if not ok:
            return self.reply(400, {"error": "invalid_request"})
        code = "4/mock-" + uuid.uuid4().hex
        with lock:
            codes[code] = (q["code_challenge"], q["redirect_uri"])
        self.send_response(302)
        self.send_header("Location", f"{q['redirect_uri']}/?state={q.get('state', '')}&code={code}&scope=x")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def device_code(self):
        """Device flow start (Google calls the address verification_url)."""
        p = self.token_params()
        ok = p.get("client_id") == CID and "drive" in p.get("scope", "")
        log(f"POST /device/code client_ok={p.get('client_id') == CID} scope={p.get('scope')}")
        if not ok:
            return self.reply(401, {"error": "invalid_client"})
        device, user = "dev-" + uuid.uuid4().hex, uuid.uuid4().hex[:8].upper()
        with lock:
            devices[device] = [user, False]
        self.reply(200, {"device_code": device, "user_code": user, "verification_url": f"http://127.0.0.1:{self.server.server_port}/device",
                         "expires_in": 1800, "interval": 1})

    def device_login(self):
        code = self.q.get("code", "")
        with lock:
            hit = [d for d, v in devices.items() if v[0] == code]
            for d in hit:
                devices[d][1] = True
        log(f"GET /device approved={bool(hit)}")
        self.reply(200 if hit else 400, {"approved": bool(hit)})

    def token(self):
        p = self.token_params()
        if p.get("grant_type") == "urn:ietf:params:oauth:grant-type:device_code":
            if p.get("client_id") != CID or p.get("client_secret") != CSEC:
                return self.reply(401, {"error": "invalid_client", "error_description": "The OAuth client was not found."})
            with lock:
                dev = devices.get(p.get("device_code", ""))
                if dev is None:
                    return self.reply(400, {"error": "invalid_grant"})
                if not dev[1]:
                    return self.reply(428, {"error": "authorization_pending", "error_description": "Precondition Required"})
                del devices[p["device_code"]]
                tok = "ya29.mock-" + uuid.uuid4().hex
                tokens[tok] = time.time() + 300
            return self.reply(200, {"access_token": tok, "expires_in": 300, "refresh_token": RTOK, "token_type": "Bearer"})
        if p.get("grant_type") == "authorization_code":
            if p.get("client_id") != CID or p.get("client_secret") != CSEC:
                return self.reply(401, {"error": "invalid_client", "error_description": "The OAuth client was not found."})
            with lock:
                challenge, redirect = codes.pop(p.get("code", ""), (None, None))
            verifier = p.get("code_verifier", "").encode()
            expect = base64.urlsafe_b64encode(hashlib.sha256(verifier).digest()).rstrip(b"=").decode()
            if challenge is None or redirect != p.get("redirect_uri") or expect != challenge:
                return self.reply(400, {"error": "invalid_grant", "error_description": "Malformed auth code."})
            tok = "ya29.mock-" + uuid.uuid4().hex
            with lock:
                tokens[tok] = time.time() + 300
            return self.reply(200, {"access_token": tok, "expires_in": 300, "refresh_token": RTOK, "token_type": "Bearer"})
        if p.get("grant_type") != "refresh_token":
            return self.reply(400, {"error": "unsupported_grant_type", "error_description": "Invalid grant_type"})
        if p.get("client_id") != CID or p.get("client_secret") != CSEC:
            return self.reply(401, {"error": "invalid_client", "error_description": "The OAuth client was not found."})
        if p.get("refresh_token") != RTOK:
            return self.reply(400, {"error": "invalid_grant", "error_description": "Bad Request"})
        tok = "ya29.mock-" + uuid.uuid4().hex
        with lock:
            tokens[tok] = time.time() + 300
        self.reply(200, {"access_token": tok, "expires_in": 300, "scope": "https://www.googleapis.com/auth/drive",
                         "token_type": "Bearer"})

    # ---- files ----
    def list(self):
        try:
            pred, parents = compile_query(self.q.get("q", ""))
        except ValueError:
            return self.fail(400, "Invalid Value", "invalid")
        for pid in parents:
            if lookup(pid) is None:
                return self.not_found(pid)
        with lock:
            found = [f for f in files.values() if f["id"] != ROOT and alive(f) and pred(f)]
        order = self.q.get("orderBy", "")
        found.sort(key=lambda f: f["createdTime"])
        for key in reversed([k.strip() for k in order.split(",") if k.strip()]):
            name, _, direction = key.partition(" ")
            if name in ("modifiedTime", "createdTime", "name"):
                found.sort(key=lambda f: f[name], reverse=direction.strip() == "desc")
        try:
            size = max(1, min(int(self.q.get("pageSize", "100")), PAGE_MAX))
            start = int(self.q.get("pageToken", "0") or 0)
        except ValueError:
            return self.fail(400, "Invalid Value", "invalid")
        page = found[start:start + size]
        fields = self.q.get("fields", "")
        inner = re.search(r"files\(([^)]*)\)", fields)
        out = {"kind": "drive#fileList", "incompleteSearch": False,
               "files": [resource(f, inner[1] if inner else None) for f in page]}
        if start + size < len(found):
            out["nextPageToken"] = str(start + size)
        self.reply(200, out)

    def get(self, fid):
        f = lookup(fid)
        if f is None:
            return self.not_found(fid)
        if self.q.get("alt") == "media":
            if f["mimeType"] == FOLDER:
                return self.fail(403, "Only files with binary content can be downloaded.", "fileNotDownloadable")
            return self.reply(200, raw=open(blob(f["id"]), "rb").read())
        self.reply(200, resource(f, self.q.get("fields")))

    def new_file(self, meta, data):
        parents = meta.get("parents") or ["root"]
        parents = [ROOT if pid == "root" else pid for pid in parents]
        for pid in parents:
            par = lookup(pid)
            if par is None or par["mimeType"] != FOLDER:
                return None, pid
        now = time.time()
        f = {"id": "1" + uuid.uuid4().hex[:32], "name": meta.get("name", "Untitled"),
             "mimeType": meta.get("mimeType", "application/octet-stream"), "parents": parents,
             "trashed": False, "createdTime": now, "modifiedTime": now}
        if f["mimeType"] != FOLDER:
            open(blob(f["id"]), "wb").write(data)
        with lock:
            files[f["id"]] = f
        return f, None

    def json_body(self):
        try:
            return json.loads(self.body or b"{}")
        except ValueError:
            return None

    def create_meta(self):
        meta = self.json_body()
        if meta is None:
            return self.fail(400, "Invalid JSON payload received.", "parseError")
        f, missing = self.new_file(meta, b"")
        if f is None:
            return self.not_found(missing)
        self.reply(200, resource(f, self.q.get("fields")))

    def update_meta(self, fid):
        f, meta = lookup(fid), self.json_body()
        if f is None:
            return self.not_found(fid)
        if meta is None:
            return self.fail(400, "Invalid JSON payload received.", "parseError")
        with lock:
            for k in ("name", "trashed"):
                if k in meta:
                    f[k] = meta[k]
            f["modifiedTime"] = time.time()
        self.reply(200, resource(f, self.q.get("fields")))

    def delete(self, fid):
        f = lookup(fid)
        if f is None:
            return self.not_found(fid)
        with lock:
            gone, todo = [], [f["id"]]
            while todo:
                cur = todo.pop()
                gone.append(cur)
                todo += [c["id"] for c in files.values() if cur in c["parents"]]
            for g in gone:
                files.pop(g, None)
                try:
                    os.remove(blob(g))
                except FileNotFoundError:
                    pass
        self.reply(204)

    def write_content(self, f, data):
        open(blob(f["id"]), "wb").write(data)
        with lock:
            f["modifiedTime"] = time.time()

    # ---- uploads ----
    def upload(self, fid):
        kind = self.q.get("uploadType", "")
        target = None
        if fid is not None:
            target = lookup(fid)
            if target is None:
                return self.not_found(fid)
        if kind == "media":
            if target is None:
                f, missing = self.new_file({}, self.body)
                return self.not_found(missing) if f is None else self.reply(200, resource(f))
            self.write_content(target, self.body)
            return self.reply(200, resource(target, self.q.get("fields")))
        if kind == "multipart":
            ctype = self.headers.get("Content-Type", "")
            m = re.match(r'multipart/(?:related|form-data);\s*boundary="?([^";]+)"?', ctype)
            if m is None:
                return self.fail(400, "Bad content type. Please use multipart.", "badContent")
            parts = multipart_parts(self.body, m[1].encode())
            if len(parts) != 2:
                return self.fail(400, "Multipart upload needs metadata and media.", "badContent")
            try:
                meta = json.loads(parts[0] or b"{}")
            except ValueError:
                return self.fail(400, "Invalid JSON payload received.", "parseError")
            data = parts[1]
            if target is not None:
                self.write_content(target, data)
                return self.reply(200, resource(target, self.q.get("fields")))
            f, missing = self.new_file(meta, data)
            return self.not_found(missing) if f is None else self.reply(200, resource(f, self.q.get("fields")))
        if kind == "resumable":
            meta = self.json_body()
            if meta is None:
                return self.fail(400, "Invalid JSON payload received.", "parseError")
            if target is None:
                for pid in meta.get("parents") or ["root"]:
                    par = lookup(pid)
                    if par is None or par["mimeType"] != FOLDER:
                        return self.not_found(pid)
            uid = uuid.uuid4().hex
            with lock:
                sessions[uid] = {"meta": meta, "target": target and target["id"], "data": bytearray()}
            path = "/upload/drive/v3/files" + (f"/{fid}" if fid else "")
            host = self.headers.get("Host", f"127.0.0.1:{PORT}")
            return self.reply(200, headers=[("Location", f"http://{host}{path}?uploadType=resumable&upload_id={uid}")])
        self.fail(400, "Invalid Value", "invalid")

    def chunk(self):
        uid = self.q["upload_id"]
        with lock:
            s = sessions.get(uid)
        if s is None:
            return self.fail(404, "Upload session not found or expired.", "notFound")
        m = re.fullmatch(r"bytes (?:(\d+)-(\d+)|\*)/(\d+|\*)", self.headers.get("Content-Range", "bytes */*"))
        if m is None:
            return self.fail(400, "Invalid Content-Range.", "badContent")
        have = len(s["data"])
        if m[1] is not None:
            first, last = int(m[1]), int(m[2])
            if first != have or last - first + 1 != len(self.body):
                return self.fail(400, "Content-Range does not match the stored bytes.", "badContent")
            s["data"] += self.body
        total = None if m[3] == "*" else int(m[3])
        if total is not None and len(s["data"]) == total:
            with lock:
                sessions.pop(uid, None)
            if s["target"] is not None:
                f = lookup(s["target"])
                if f is None:
                    return self.not_found(s["target"])
                self.write_content(f, bytes(s["data"]))
                return self.reply(200, resource(f))
            f, missing = self.new_file(s["meta"], bytes(s["data"]))
            return self.not_found(missing) if f is None else self.reply(200, resource(f))
        hdr = [("Range", f"bytes=0-{len(s['data']) - 1}")] if s["data"] else []
        self.reply(308, headers=hdr)

    def cancel(self):
        with lock:
            sessions.pop(self.q["upload_id"], None)
        self.reply(499)

    def do_GET(self): self.handle_one("GET")
    def do_POST(self): self.handle_one("POST")
    def do_PATCH(self): self.handle_one("PATCH")
    def do_PUT(self): self.handle_one("PUT")
    def do_DELETE(self): self.handle_one("DELETE")


ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
