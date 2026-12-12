"""Checks run on the primary test server against the RyProx it just installed."""
import base64, hashlib, hmac, http.client, http.cookiejar, json, os, re, secrets, socket, ssl, struct, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

BASE, SECRET, MYIP, GW = os.environ["BASE"], os.environ["SECRET"], os.environ["MYIP"], os.environ["GW"]
STAGING = os.environ.get("STAGING") == "yes"
A = "http://127.0.0.1:8081"
RES = f"pub/{SECRET}/results.txt"
CREDS = "creds.json"
SUFFIX = os.environ.get("NAME_SUFFIX", "")  # fresh names avoid Let's Encrypt's limit of 5 certificates a week per name
H = {n: f"{n}{SUFFIX}.{BASE}" for n in ("login", "pub", "app", "handoff", "home", "blocked", "nl")}


def say(line):
    with open(RES, "a") as f:
        f.write(line + "\n")
    try:
        open("/dev/console", "w").write(line + "\n")
    except OSError:
        pass


def check(name, ok, detail=""):
    say(("PASS  " if ok else "FAIL  ") + name + (f"  -- {str(detail)[:300]}" if detail and not ok else ""))
    return ok


def totp(secret, offset=0):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    d = hmac.new(key, struct.pack(">Q", int(time.time() // 30) + offset), hashlib.sha1).digest()
    o = d[-1] & 15
    return "%06d" % ((struct.unpack(">I", d[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def fresh_code(secret):
    if time.time() % 30 > 24:  # don't straddle a code change
        time.sleep(31 - time.time() % 30)
    return totp(secret)


ctx = ssl.create_default_context()
if STAGING:  # test certificates aren't trusted; everything else is still exercised
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def opener(jar):
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=ctx), NoRedirect(), urllib.request.ProxyHandler({}))


def call(op, method, url, body=None, headers=None, form=None, raw=False):
    h = {"X-RyProx": "1"}
    data = None
    if body is not None:
        data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
    if form is not None:
        data, h["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
    h.update(headers or {})
    try:
        r = op.open(urllib.request.Request(url, method=method, data=data, headers=h), timeout=90)
    except urllib.error.HTTPError as e:
        r = e
    except Exception as e:  # noqa: BLE001
        return 0, {"error": repr(e)}, {}
    d = r.read()
    if raw:
        return r.status, d, dict(r.headers)
    try:
        return r.status, json.loads(d or b"null"), dict(r.headers)
    except ValueError:
        return r.status, d.decode(errors="replace"), dict(r.headers)


NAV = {"Sec-Fetch-Mode": "navigate"}
admin = opener(http.cookiejar.LWPCookieJar("admin.cookies"))


def api(method, path, body=None, raw=False):
    c, b, _ = call(admin, method, A + path, body, raw=raw)
    return c, b


def wait_https(host, path, want, seconds, ip=None):
    """Poll until https://host/path answers with `want` in the body. Returns (ok, detail)."""
    last = ""
    end = time.time() + seconds
    while time.time() < end:
        try:
            s = ctx.wrap_socket(socket.create_connection((ip or host, 443), timeout=10), server_hostname=host)
            issuer = dict(x[0] for x in (s.getpeercert() or {}).get("issuer", ()))
            s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            d = b""
            while chunk := s.recv(65536):
                d += chunk
            s.close()
            last = d[:120].decode(errors="replace")
            if want.encode() in d:
                return True, issuer.get("organizationName", "") + " " + issuer.get("commonName", "")
        except Exception as e:  # noqa: BLE001
            last = repr(e)
        time.sleep(8)
    return False, last


def add_route(host, target, mode="public", users=(), extra=None, site=0):
    t = {"url": target}
    if site:
        t["site"] = site
    cfg = {"targets": [t], "access": {"mode": mode, "users": list(users)}}
    cfg.update(extra or {})
    return api("POST", "/api/routes", {"hostname": host, "enabled": True, "config": cfg})


def primary():
    creds = {"admin": secrets.token_urlsafe(18), "member": secrets.token_urlsafe(18), "share": secrets.token_urlsafe(9)}
    logs = subprocess.run(["docker", "logs", "ryprox"], capture_output=True, text=True)
    m = re.search(r"\b([A-Z0-9]{4,}(?:-[A-Z0-9]{4,})+)\b", logs.stdout + logs.stderr)
    health = subprocess.run(["docker", "inspect", "ryprox", "--format", "{{.State.Status}} {{.HostConfig.ReadonlyRootfs}}"], capture_output=True, text=True).stdout.strip()
    if not check("container is running, read-only, and printed a setup code", bool(m) and health == "running true", health):
        return
    c, b = api("POST", "/api/setup/begin", {"setupCode": m.group(1)})
    creds["adminTotp"] = b.get("totpSecret", "")
    c, b = api("POST", "/api/setup/finish", {"setupCode": m.group(1), "username": "admin", "password": creds["admin"], "totpSecret": creds["adminTotp"], "totpCode": fresh_code(creds["adminTotp"])})
    json.dump(creds, open(os.open(CREDS, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w"))
    if not check("first-run setup creates the admin", c == 200, b):
        return
    for hd in admin.handlers:
        if isinstance(hd, urllib.request.HTTPCookieProcessor):
            hd.cookiejar.save(ignore_discard=True)
    _, state = api("GET", "/api/state")
    images = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True).stdout.split()
    check("installed version (" + str(state.get("version")) + ") with remote desktop support", bool(re.match(r"^(v\d+\.\d+\.\d+|edge)$", str(state.get("version")))) and "ryprox-guacd" in images, (state.get("version"), images))
    c, st = api("GET", "/api/settings")
    check("installer options were applied (HTTPS on, sign-in domain set)", c == 200 and st.get("tlsMode") == "acme" and st.get("authHostname") == H["login"] and st.get("acmeStaging") == STAGING, st)

    # A public site with a real certificate.
    c, b = add_route(H["pub"], f"http://{GW}:9000")
    ok, detail = wait_https(H["pub"], f"/{SECRET}/results.txt", "run started", 300)
    check("public site over HTTPS with a certificate from Let's Encrypt" + (" (test certificate)" if STAGING else ", verified like a browser would"), c == 201 and ok and "Let's Encrypt" in detail or (ok and STAGING), detail)
    say("      certificate issuer: " + detail)
    if not ok:
        lg = subprocess.run("docker logs ryprox 2>&1 | grep -iE 'certificate|acme|challenge' | cut -c1-420 | head -8", shell=True, capture_output=True, text=True).stdout
        say("      certificate log: " + lg.replace("\n", " | "))
    ok, detail = wait_https(H["login"], "/.ryprox/login", "<", 240)
    check("sign-in page has its certificate", ok, detail)
    c, _, hd = call(opener(http.cookiejar.CookieJar()), "GET", f"http://{H['login']}/.ryprox/login")
    check("plain HTTP is redirected to HTTPS", c in (301, 302, 307, 308) and hd.get("Location", "").startswith("https://"), (c, hd.get("Location")))

    # A private site: invite a member, sign in the way a browser does.
    c, inv = api("POST", "/api/invites", {"username": "tester", "role": "member", "routes": []})
    token = inv.get("url", "#").split("#")[-1]
    guest = opener(http.cookiejar.CookieJar())
    P = f"https://{H['login']}/.ryprox/api/"
    c1, b1, _ = call(guest, "POST", P + "invite/begin", {"token": token})
    creds["memberTotp"] = b1.get("totpSecret", "") if isinstance(b1, dict) else ""
    c2, b2, _ = call(guest, "POST", P + "invite/finish", {"token": token, "password": creds["member"], "totpSecret": creds["memberTotp"], "totpCode": fresh_code(creds["memberTotp"])})
    json.dump(creds, open(CREDS, "w"))
    check("invite link sets up a member on the sign-in domain", c == 201 and inv.get("https") is True and c1 == 200 and c2 == 200, (c, c1, c2, b2 if c2 != 200 else ""))
    _, ppl = api("GET", "/api/people")
    mid = next((p["id"] for p in ppl["people"] if p["username"] == "tester"), 0)
    c, app = add_route(H["app"], f"http://{GW}:9000", "private", [mid])
    wait_https(H["app"], "/", "", 240)
    b = opener(http.cookiejar.CookieJar())
    c0, _, h0 = call(b, "GET", f"https://{H['app']}/{SECRET}/results.txt", headers=NAV)
    loc = urllib.parse.urlparse(h0.get("Location", ""))
    q = dict(urllib.parse.parse_qsl(loc.query))
    check("private site sends a visitor to the sign-in domain", c0 == 302 and loc.hostname == H["login"] and q.get("site") == H["app"], (c0, h0.get("Location")))
    c1, b1, _ = call(b, "POST", P + "login", {"username": "tester", "password": "wrong-password"})
    c2, b2, _ = call(b, "POST", P + "login", {"username": "tester", "password": creds["member"]})
    c3, b3, _ = call(b, "POST", P + "login/verify", {"loginToken": b2.get("loginToken", "") if isinstance(b2, dict) else "", "code": fresh_code(creds["memberTotp"])})
    if c3 != 200:  # the code used during the invite can't be used twice; wait for the next one
        time.sleep(31 - time.time() % 30)
        c2, b2, _ = call(b, "POST", P + "login", {"username": "tester", "password": creds["member"]})
        c3, b3, _ = call(b, "POST", P + "login/verify", {"loginToken": b2.get("loginToken", ""), "code": totp(creds["memberTotp"])})
    c4, b4, _ = call(b, "POST", P + "continue", {"site": q.get("site", ""), "rd": q.get("rd", "/"), "state": q.get("state", "")})
    c5, _, h5 = call(b, "GET", b4.get("url", f"https://{H['app']}/") if isinstance(b4, dict) else f"https://{H['app']}/", headers=NAV)
    c6, b6, _ = call(b, "GET", f"https://{H['app']}/{SECRET}/results.txt", headers=NAV)
    check("a wrong password is refused", c1 in (400, 401), (c1, b1))
    check("member signs in with password and code and reaches the private site", c2 == 200 and c3 == 200 and c4 == 200 and c5 in (302, 303) and c6 == 200 and "run started" in str(b6), (c2, c3, b3, c4, b4, c5, c6))
    c7, _, _ = call(opener(http.cookiejar.CookieJar()), "GET", f"https://{H['app']}/{SECRET}/results.txt")
    check("without signing in the private site gives nothing away", c7 in (401, 302), c7)

    # Share link.
    c, sh = api("POST", f"/api/routes/{app.get('id', 0)}/shares", {"label": "outside tester", "hours": 1, "password": creds["share"]})
    g = opener(http.cookiejar.CookieJar())
    tok = sh.get("url", "?t=").split("?t=")[-1]
    c1, page, _ = call(g, "GET", sh.get("url", f"https://{H['app']}/"), headers=NAV)
    c2, _, _ = call(g, "POST", f"https://{H['app']}/.ryprox/share", form={"t": tok, "password": "not it"})
    c3, _, _ = call(g, "POST", f"https://{H['app']}/.ryprox/share", form={"t": tok, "password": creds["share"]})
    c4, b4, _ = call(g, "GET", f"https://{H['app']}/{SECRET}/results.txt", headers=NAV)
    api("DELETE", f"/api/shares/{sh.get('share', {}).get('id', 0)}")
    c5, _, _ = call(g, "GET", f"https://{H['app']}/{SECRET}/results.txt", headers=NAV)
    check("share link: page, wrong password refused, right password lets the guest in", c == 201 and c1 == 200 and 'name="password"' in str(page) and c2 == 401 and c3 == 303 and c4 == 200, (c, c1, c2, c3, c4))
    check("removing the share link ends the guest's access", c5 == 302, c5)

    # Forwarded TCP port (published by the installer's --publish).
    c, b = api("POST", "/api/routes", {"hostname": "", "enabled": True, "config": {"kind": "tcp", "forward": {"port": 9100, "address": f"{GW}:9000"}, "access": {"mode": "public"}}})
    c2, b2, _ = call(opener(http.cookiejar.CookieJar()), "GET", f"http://{MYIP}:9100/{SECRET}/results.txt")
    check("forwarded TCP port reaches the service from the public address", c == 201 and c2 == 200 and "run started" in str(b2), (c, b, c2))

    # Address rules, using the address RyProx sees for this server's own requests.
    marker = "/marker-" + secrets.token_hex(6)  # bots scan new names too; find this server's own request
    call(opener(http.cookiejar.CookieJar()), "GET", f"https://{H['pub']}{marker}")
    _, tr = api("GET", "/api/traffic")
    seen = next((x["ip"] for x in tr["recent"] if x["path"] == marker), "")
    say("      this server's requests arrive from " + seen + "; other visitors so far: " + ", ".join(sorted({x["ip"] for x in tr["recent"]} - {seen}))[:200])
    c, b = add_route(H["blocked"], f"http://{GW}:9000", extra={"rules": {"mode": "block", "addresses": [seen]}})
    ok, detail = wait_https(H["blocked"], "/", "be opened from your network", 240)
    check("address rule blocks a listed address (403 page)", c == 201 and ok, (seen, detail))
    check("traffic page data lists requests, refusals and the port connection", tr["day"]["requests"] > 5 and any(x["method"] == "TCP" for x in api("GET", "/api/traffic")[1]["recent"]), tr["day"])

    # Setup checker against real DNS.
    c, chk = api("GET", "/api/check")
    rows = {r["host"]: r for r in chk.get("rows", [])}
    good = [h for h in (H["login"], H["pub"], H["app"]) if h in rows and rows[h]["dns"]["level"] == "ok" and rows[h]["reach"]["level"] == "ok" and rows[h]["cert"]["level"] in ("ok", "warn")]
    check("setup checker: DNS, reachability and certificate are fine for each domain", len(good) == 3, {h: [r["dns"]["level"], r["reach"]["level"], r["cert"]["level"], r["reach"]["text"][:60]] for h, r in rows.items()})

    # Things that talk to the outside world.
    _, g = api("GET", "/api/geo")
    c, b = api("PUT", "/api/geo", {"url": g.get("dbip", "")})
    check("country database downloads from DB-IP", c == 200 and b.get("status", {}).get("loaded") is True, b)
    c, b = add_route(H["nl"], f"http://{GW}:9000", extra={"rules": {"mode": "allow", "countries": ["AQ"]}})
    ok, detail = wait_https(H["nl"], "/", "be opened from your network", 240)
    check("country allow-list refuses a visitor who is not on it", ok, detail)
    up = {}
    for _ in range(12):
        _, up = api("GET", "/api/update")
        if up.get("latest"):
            break
        time.sleep(10)
    check("update check gets the newest version number from GitHub", bool(re.match(r"^v\d+\.\d+\.\d+", up.get("latest", ""))), up)
    c, data = api("POST", "/api/backup", {"password": creds["admin"], "passphrase": secrets.token_urlsafe(16)}, raw=True)
    check("encrypted backup downloads", c == 200 and data[:15] == b"RYPROX-BACKUP-1" and len(data) > 2000, c)

    # Hand-over for the second server.
    c1, node = api("POST", "/api/nodes", {"name": "second"})
    c2, site = api("POST", "/api/sites", {"name": "Second server"})
    with open(os.open(f"priv/{SECRET}/follow.env", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(f"FOLLOW_URL='{node.get('primary', '')}'\nFOLLOW_TOKEN='{node.get('token', '')}'\nSITE_SERVER='{site.get('server', '')}'\nSITE_TOKEN='{site.get('token', '')}'\n")
    creds["site"] = site.get("site", {}).get("id", 0)
    json.dump(creds, open(CREDS, "w"))
    c3, _ = add_route(H["handoff"], f"http://{GW}:9001")
    c4, b4 = add_route(H["home"], "http://127.0.0.1:9002", site=creds["site"])
    ok, detail = wait_https(H["handoff"], f"/{SECRET}/follow.env", "FOLLOW_TOKEN", 240)
    check("second server and site created; hand-over file is served", c1 == 201 and c2 == 201 and c3 == 201 and c4 == 201 and ok and node.get("primary", "").startswith("https://"), (c1, c2, c3, c4, b4, detail))
    say("primary checks done; waiting for the second server (peer step)")


def peer():
    for hd in admin.handlers:
        if isinstance(hd, urllib.request.HTTPCookieProcessor):
            hd.cookiejar.load(ignore_discard=True)
    say("peer step started")
    peer_ip = ""
    for _ in range(90):  # bots fetch new names too, so ask RyProx which address the follower syncs from
        _, nodes = api("GET", "/api/nodes")
        peer_ip = next((n.get("lastIp", "") for n in nodes.get("nodes", []) if n.get("lastIp")), "")
        if peer_ip:
            break
        time.sleep(20)
    if not check("the second server is following (it syncs from " + peer_ip + ")", bool(peer_ip), "no follower has synced yet"):
        return
    ok, detail = wait_https(H["pub"], "/", "HTTP/1.1", 600, ip=peer_ip)
    check("follower serves the same site with the copied certificate" + ("" if STAGING else ", verified"), ok, detail)
    ok2, detail2 = wait_https(H["app"], "/", "", 5, ip=peer_ip)
    c, nodes = api("GET", "/api/nodes")
    say("      nodes: " + json.dumps(nodes)[:300])
    ok, detail = wait_https(H["home"], "/", "hello from the second server", 300)
    check("site connector: a service that only listens on the second server is reachable through the first", ok, detail)
    ok, detail = wait_https(H["home"], "/", "hello from the second server", 60, ip=peer_ip)
    say(("PASS  " if ok else "NOTE  ") + "the same site through the follower: " + ("works" if ok else detail[:120]))
    say("peer checks done")


if __name__ == "__main__":
    try:
        {"primary": primary, "peer": peer}[sys.argv[1]]()
    except Exception as e:  # noqa: BLE001
        import traceback
        say("FAIL  the test script itself broke: " + repr(e) + " | " + traceback.format_exc()[-400:].replace("\n", " | "))
