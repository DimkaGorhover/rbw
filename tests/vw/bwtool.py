"""Independent Bitwarden client for seeding and checking a local Vaultwarden.

  bwtool.py URL EMAIL mkitem   create a login from a JSON spec on stdin:
      {"name", "username", "password", "notes", "totp", "uri",
       "fields": {name: value}, "favorite", "reprompt", "archived"}
  bwtool.py URL EMAIL dump     decrypt the whole vault

The account password comes from $E2E_PASSWORD, never argv.
"""
import base64, hashlib, hmac, json, os, sys, urllib.error, urllib.parse, urllib.request, uuid
from cryptography.hazmat.primitives import hashes, padding as sympad
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

url, email, cmd = sys.argv[1:4]
password = os.environ["E2E_PASSWORD"]
b64, unb64 = (lambda b: base64.b64encode(b).decode()), base64.b64decode

def req(method, path, body=None, token=None, form=False):
    # vaultwarden sends archivedDate only to recent clients
    headers = {"Accept": "application/json", "Device-Type": "8", "Bitwarden-Client-Version": "2025.12.0"}
    data = None
    if body is not None:
        if form:
            data = urllib.parse.urlencode(body).encode(); headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            data = json.dumps(body).encode(); headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        out = urllib.request.urlopen(urllib.request.Request(url + path, data, headers, method=method)).read()
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path}: {e.code} {e.read().decode()}")
    return json.loads(out) if out else None

pre = req("POST", "/identity/accounts/prelogin", {"email": email})
master = hashlib.pbkdf2_hmac("sha256", password.encode(), email.lower().encode(), pre["kdfIterations"], 32)
mph = b64(hashlib.pbkdf2_hmac("sha256", master, password.encode(), 1, 32))
at = req("POST", "/identity/connect/token", {
    "grant_type": "password", "username": email, "password": mph, "scope": "api offline_access",
    "client_id": "web", "deviceType": "9", "deviceIdentifier": str(uuid.uuid5(uuid.NAMESPACE_DNS, email)),
    "deviceName": "bwtool"}, form=True)["access_token"]
stretched = (HKDFExpand(hashes.SHA256(), 32, b"enc").derive(master), HKDFExpand(hashes.SHA256(), 32, b"mac").derive(master))

def dec_raw(cs, key):
    ty, rest = cs.split(".", 1); assert ty == "2", ty
    iv, ct, mac = [unb64(x) for x in rest.split("|")]
    assert hmac.compare_digest(hmac.new(key[1], iv + ct, hashlib.sha256).digest(), mac), "bad mac"
    d = Cipher(algorithms.AES(key[0]), modes.CBC(iv)).decryptor(); p = d.update(ct) + d.finalize()
    u = sympad.PKCS7(128).unpadder(); return u.update(p) + u.finalize()

def enc_raw(data, key):
    iv = os.urandom(16); p = sympad.PKCS7(128).padder(); data = p.update(data) + p.finalize()
    e = Cipher(algorithms.AES(key[0]), modes.CBC(iv)).encryptor(); ct = e.update(data) + e.finalize()
    return f"2.{b64(iv)}|{b64(ct)}|{b64(hmac.new(key[1], iv + ct, hashlib.sha256).digest())}"

sync = req("GET", "/api/sync", token=at)
raw = dec_raw(sync["profile"]["key"], stretched)
ukey = (raw[:32], raw[32:])

if cmd == "mkitem":
    s = json.load(sys.stdin)
    e = lambda v: enc_raw(v.encode(), ukey) if v is not None else None
    c = req("POST", "/api/ciphers", {
        "type": 1, "name": e(s["name"]), "notes": e(s.get("notes")),
        "encryptedFor": sync["profile"]["id"], "favorite": bool(s.get("favorite")), "reprompt": 1 if s.get("reprompt") else 0,
        "login": {"username": e(s.get("username")), "password": e(s.get("password")), "totp": e(s.get("totp")),
                  "uris": [{"uri": e(s["uri"]), "match": None}] if s.get("uri") else []},
        "fields": [{"type": 0, "name": e(k), "value": e(v), "linkedId": None}
                   for k, v in (s.get("fields") or {}).items()]}, token=at)
    if s.get("archived"):
        req("PUT", f"/api/ciphers/{c['id']}/archive", token=at)
    print(c["id"])
elif cmd == "dump":
    d = lambda v: dec_raw(v, ukey).decode() if v else None
    out = [{"name": d(c["name"]), "favorite": c.get("favorite"), "reprompt": c.get("reprompt"),
            "archived": bool(c.get("archivedDate"))} for c in sync["ciphers"]]
    print(json.dumps(sorted(out, key=lambda i: i["name"])))
else:
    sys.exit(f"unknown command {cmd}")
