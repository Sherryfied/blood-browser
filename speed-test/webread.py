"""Read company websites safely. Standard Python only.

Usage: python -I -X utf8 scripts/webread.py <engine_dir> <list.csv> [--refresh]
Safety: only http and https on the normal ports; every address, also after a redirect, must be a public internet address, and the
connection goes to exactly the address that was checked; size and total time are limited; robots.txt is obeyed; a refusal is final.
Page text is untrusted data. It is only searched with fixed patterns: nothing in it is ever run or followed as an instruction.
Reliability: temporary failures are tried again with growing pauses; one request at a time per site; each site is saved as soon as it is
read, so a stopped run continues where it was; saved pages are used for 30 days, then the site is asked whether they changed.
Emails and phone numbers are removed before saving, and pages about people (team, staff, doctors, board) are not opened.
"""
import collections, concurrent.futures as cf, csv, dataclasses, datetime, html, http.client, ipaddress, json, os, random, re, socket, ssl, sys, threading, time, urllib.parse, urllib.request, urllib.robotparser, zlib

AGENT = "Mozilla/5.0 (compatible; company-page-reader)"
KEEP_DAYS, RETRY_DAYS, WORKERS, PAGE_TEXT = 30, 1, 16, 60000
EMAIL = re.compile(r"[\w.+-]{1,64}\s?(?:@|\(at\)|\[at\])\s?[\w-]+(?:\.[\w-]+)+", re.I)
_S = r"[ .\-\u00a0\u2010-\u2015/]"
PHONE = re.compile(r"(?<![\d-])(?:\+?1" + _S + r"?)?\(?[2-9]\d{2}\)?" + _S + r"{0,3}\d{3}" + _S + r"{1,3}\d{4}(?!\d)")
WANT = re.compile(r"contact|about|location|find-us|visit", re.I)
PEOPLE = re.compile(r"team|staff|people|leader|board|director|provider|physician|doctor|bio|employee|career|job", re.I)
CTX = ssl.create_default_context()


class Refused(Exception):
    """Not a public web address. Never tried again."""


class Failed(Exception):
    """No usable answer."""


@dataclasses.dataclass
class Reply:
    url: str
    status: int
    body: bytes = b""
    ctype: str = ""
    etag: str = ""
    modified: str = ""


NAMES = ("https://dns.google/resolve?", "https://cloudflare-dns.com/dns-query?")


def dns(host):
    """this computer's own name service; when it finds nothing or fails, public ones are asked (only the public name is sent). Every address found is still checked by public().
    Only a clear answer of a public service means that a name does not exist: this network's own service says so by mistake when it is busy."""
    try: return list(dict.fromkeys(a[4][0] for a in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)))
    except socket.gaierror: pass
    for n in range(4):
        try:
            q = urllib.request.Request(NAMES[n % 2] + urllib.parse.urlencode(dict(name=host, type="A")), headers={"Accept": "application/dns-json"})
            with urllib.request.urlopen(q, timeout=8) as r: j = json.loads(r.read(100_000))
        except (OSError, ValueError): time.sleep(n * .5); continue
        ips = [a["data"] for a in j.get("Answer", []) if a.get("type") == 1]
        if ips: return ips
        if j.get("Status") in (0, 3): raise socket.gaierror(socket.EAI_NONAME, "no address")
    raise socket.gaierror(socket.EAI_AGAIN, "no name service answered")


NO_NAME = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME), 11001, 11004}   # the name really has no address; any other lookup error is temporary


def public(ip):
    a = ipaddress.ip_address(ip.split("%")[0])
    a = getattr(a, "ipv4_mapped", None) or a
    return a.is_global and not a.is_multicast


class Reader:
    def __init__(self, resolve=dns, connect=None, total=20, max_bytes=3_000_000, tries=3, gap=1.0, backoff=1.0):
        self.resolve, self.connect, self.total, self.max, self.tries, self.gap, self.backoff = resolve, connect, total, max_bytes, tries, gap, backoff
        self.lock, self.sites = threading.Lock(), {}

    def _turn(self, host):
        key = ".".join(host.split(".")[-2:])
        with self.lock:
            return self.sites.setdefault(key, [threading.Lock(), 0.0])

    def _check(self, url):
        u = urllib.parse.urlsplit(url)
        try: port = u.port or (443 if u.scheme == "https" else 80)
        except ValueError: raise Refused("bad port")
        host = (u.hostname or "").rstrip(".").lower()
        if u.scheme not in ("http", "https") or port not in (80, 443) or u.username or u.password or not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", host) or re.fullmatch(r"[\d.]+|.*\.(localhost|local|internal|lan|home|corp)", host):
            raise Refused("not a normal web address: " + url[:80])
        try: ips = self.resolve(host)
        except UnicodeError: raise Failed("the name does not exist")
        except OSError as e: raise Failed("the name does not exist" if not isinstance(e, socket.gaierror) or e.errno in NO_NAME else "name lookup failed")
        if not ips or not all(public(i) for i in ips): raise Refused("not a public internet address: " + host)
        return u, host, port, ips

    def _open(self, ips, port, end):
        """connect to one of the checked addresses, so the name cannot change in between; IPv4 first, at most three"""
        L = sorted(ips, key=lambda i: ":" in i)[:3]
        for n, ip in enumerate(L):
            left = end - time.monotonic()
            if left <= 0: raise Failed("time limit")
            try: return socket.create_connection(self.connect(ip, port) if self.connect else (ip, port), timeout=min(8, left))
            except OSError:
                if n == len(L) - 1: raise

    @staticmethod
    def _tls(sock, host, ctx):
        try: return ctx.wrap_socket(sock, server_hostname=host)
        except BaseException: sock.close(); raise

    def _completed(self, ips, port, host, end):
        """The certificate names where its issuer's certificate is kept: fetch that one. The whole chain must still end at a root this computer trusts, and the name and dates must be right."""
        look = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); look.check_hostname = False; look.verify_mode = ssl.CERT_NONE   # only to see the certificate: no request is sent on this connection
        try:
            with self._tls(self._open(ips, port, end), host, look) as s: der = s.getpeercert(True)
            ctx = ssl.create_default_context(); ctx.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
            for _ in range(2):
                m = re.search(rb"\x2b\x06\x01\x05\x05\x07\x30\x02\x86(.)(http://[!-~]+)", der, re.S)
                if not m: break
                r, _x = self._once(m[2][:m[1][0]].decode("ascii"), end, {})
                if r.status != 200 or len(r.body) > 20000: break
                der = ssl.PEM_cert_to_DER_cert(r.body.decode("ascii")) if r.body.startswith(b"-----BEGIN") else r.body
                ctx.load_verify_locations(cadata=der)
            return ctx if _ or m else None
        except (OSError, ValueError, Failed, Refused): return None

    def _once(self, url, end, head):
        for _ in range(6):
            u, host, port, ips = self._check(url)
            left = end - time.monotonic()
            if left <= 0: raise Failed("time limit")
            sock = None
            try:
                sock = self._open(ips, port, end)
                if u.scheme == "https":
                    try: sock = self._tls(sock, host, CTX)
                    except ssl.SSLCertVerificationError as e:
                        if e.verify_code not in (20, 21): raise   # 20, 21: the site forgot to send the middle certificate
                        ctx = self._completed(ips, port, host, end)
                        if not ctx: raise
                        sock = self._tls(self._open(ips, port, end), host, ctx)
                c = http.client.HTTPConnection(host, port); c.sock = sock
                path = urllib.parse.quote(u.path or "/", safe="/%:@!$&'()*+,;=~-._") + ("?" + urllib.parse.quote(u.query, safe="/%:@!$&'()*+,;=~-._?") if u.query else "")
                c.request("GET", path, headers={"Host": host, "User-Agent": AGENT, "Accept": "text/html,text/plain,application/json;q=.9,*/*;q=.5", "Accept-Encoding": "gzip", "Connection": "close", **head})
                r = c.getresponse()
                if r.status in (301, 302, 303, 307, 308) and r.headers.get("Location"):
                    url = urllib.parse.urljoin(url, r.headers["Location"]); continue
                raw = bytearray()
                while len(raw) < self.max and not r.isclosed():
                    left = end - time.monotonic()
                    if left <= 0: raise Failed("time limit")
                    sock.settimeout(min(8, left))
                    b = r.read1(min(65536, self.max - len(raw)))
                    if not b: break
                    raw += b
                b = bytes(raw)
                if "gzip" in (r.headers.get("Content-Encoding") or ""):
                    try: b = zlib.decompressobj(31).decompress(b, self.max * 4)
                    except zlib.error: raise Failed("damaged page")
                return Reply(url, r.status, b, r.headers.get("Content-Type") or "", r.headers.get("ETag") or "", r.headers.get("Last-Modified") or ""), r.headers.get("Retry-After") or ""
            except ssl.SSLCertVerificationError as e:
                raise Failed("SSLCertVerificationError")
            except (OSError, http.client.HTTPException, ValueError) as e:
                raise Failed(type(e).__name__)
            finally:
                if sock: sock.close()
        raise Failed("too many redirects")

    def get(self, url, etag="", modified=""):
        head = {k: v for k, v in (("If-None-Match", etag), ("If-Modified-Since", modified)) if v}
        site = self._turn(urllib.parse.urlsplit(url).hostname or "")
        for n in range(self.tries):
            wait = self.backoff * 2 ** n * (1 + random.random() / 2)
            try:
                with site[0]:
                    pause = site[1] + self.gap - time.monotonic()
                    if pause > 0: time.sleep(pause)
                    try: r, after = self._once(url, time.monotonic() + self.total, head)
                    finally: site[1] = time.monotonic()
                if r.status not in (429, 500, 502, 503, 504) or n == self.tries - 1: return r
                if after.isdigit():
                    if int(after) > 20: return r
                    wait = max(wait, int(after))
            except Failed as e:
                if n == self.tries - 1 or str(e) in ("the name does not exist", "too many redirects", "SSLCertVerificationError"): raise
            time.sleep(wait)


def decode(r):
    m = re.search(rb'charset=["\']?([\w-]+)', r.ctype.encode("ascii", "ignore") + b" " + r.body[:3000])
    try: return r.body.decode(m[1].decode() if m else "utf-8", "replace")
    except LookupError: return r.body.decode("utf-8", "replace")


def clean(t):
    if re.search(r"@|[(\[]at[)\]]", t, re.I): t = EMAIL.sub("[email removed]", t)   # without an @ there is no address to look for
    return PHONE.sub("[phone removed]", t)


def drop_blocks(h):
    """remove scripts, styles, drawings and comments in one pass; a block that never closes is looked for once only, so a broken page cannot hold up the run"""
    out, at, never = [], 0, set()
    for m in re.finditer(r"<(script|style|noscript|svg)\b|<!--", h):
        end = f"</{m[1]}>" if m[1] else "-->"
        if m.start() < at or end in never: continue
        e = h.find(end, m.end())
        if e < 0: never.add(end); continue
        out += [h[at:m.start()], " "]; at = e + len(end)
    return "".join(out) + h[at:]


def text_of(h):
    h = drop_blocks(h); k = h.rfind(">") + 1  # no tag can end after the last ">", so do not look for one there
    return clean(re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", h[:k]) + h[k:]))).strip()


def host_of(url):
    return re.sub(r"^www\.", "", (urllib.parse.urlsplit(url).hostname or "").lower())


def read_site(domain, reader, old=None, scheme="https", budget=45):
    """home page plus up to two contact or about pages"""
    out, err, t0 = dict(domain=domain, read=datetime.date.today().isoformat(), status="", pages=[]), "", time.monotonic()
    saved = {p["url"]: p for p in (old or {}).get("pages", [])}

    def page(url):
        o = saved.get(url, {})
        r = reader.get(url, o.get("etag", ""), o.get("modified", ""))
        if r.status == 304: return r, None, o
        if r.status != 200: return r, None, None
        h = decode(r) if "html" in (r.ctype or "html") else ""
        return r, h, dict(url=r.url, text=text_of(h)[:PAGE_TEXT], etag=r.etag, modified=r.modified)

    doors = [(scheme, domain), (scheme, "www." + domain)]
    for door, host in doors:
        if time.monotonic() - t0 > budget: break
        base, rp = door + "://" + host, urllib.robotparser.RobotFileParser()
        try:
            rb = reader.get(base + "/robots.txt")
            if rb.status >= 500 or rb.status == 429: err = f"busy ({rb.status})"; continue
            rp.parse(decode(rb).splitlines() if rb.status == 200 and "html" not in rb.ctype else [])
            if not rp.can_fetch(AGENT, base + "/"): out["status"] = "robots.txt says no"; return out
            r, h, p = page(base + "/")
        except Refused: out["status"] = "refused: not a public address"; return out
        except Failed as e:
            err = f"no answer: {e}"
            if door == "https" and str(e) in ("SSLCertVerificationError", "SSLError", "SSLEOFError", "ConnectionRefusedError") and ("http", host) not in doors: doors.append(("http", host))   # broken or no https: the plain site, if it has one
            continue
        if p is None:
            err = f"blocked ({r.status})" if r.status in (401, 403, 406, 429, 503) else f"error {r.status}"
            if r.status in (401, 403, 406, 429): break  # the site said no: do not try another door
            continue
        if h is None: out.update({k: old[k] for k in ("final_domain", "title", "description", "links") if k in old}); links = old.get("links", [])
        else:
            m, links = re.search(r"(?is)<title[^>]*>(.*?)</title>", h), []
            out["final_domain"], out["title"] = host_of(r.url), text_of(m[1])[:200] if m else ""
            d = next((x for t in re.findall(r"(?is)<meta\b[^>]*>", h[:h.rfind(">") + 1]) if re.search(r"(?i)(?:name|property)\s*=\s*[\"']?(?:og:)?description\b", t) for x in [re.search(r"(?is)\bcontent\s*=\s*(\"[^\"]*\"|'[^']*')", t)] if x and len(x[1]) > 30), None)
            out["description"] = text_of(d[1][1:-1])[:400] if d else ""
            for l in re.findall(r'href=["\']([^"\'#]+)', h):
                try: u = urllib.parse.urljoin(r.url, html.unescape(l).strip()).split("#")[0]; path = urllib.parse.urlsplit(u).path; same = host_of(u) == host_of(r.url)
                except ValueError: continue
                if same and WANT.search(path) and not PEOPLE.search(path) and u not in links and not re.search(r"\.(pdf|jpe?g|png|css|js|ico|svg|xml)$", path, re.I): links.append(u)
            links = out["links"] = sorted(links, key=lambda u: (not re.search("contact", u, re.I), len(u)))[:2]
        out["pages"].append(p)
        for u in links:
            if time.monotonic() - t0 < budget and rp.can_fetch(AGENT, u):
                try:
                    p = page(u)[2]
                    if p: out["pages"].append(p)
                except (Failed, Refused): pass
        out["status"] = "read" if len(re.findall(r"\w{3,}", " ".join(p["text"] for p in out["pages"]))) >= 80 else "needs a browser"
        return out
    out["status"] = err or "no answer"
    return out


def save(path, obj):
    tmp = f"{path}.{threading.get_ident()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f: json.dump(obj, f, ensure_ascii=False)
    os.replace(tmp, path)


def load(path):
    try: return json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError): return None


def read_many(domains, folder, reader=None, refresh=False, scheme="https", workers=WORKERS):
    reader, n, today = reader or Reader(), collections.Counter(), datetime.date.today()
    os.makedirs(folder, exist_ok=True)

    def one(d):
        f = os.path.join(folder, d + ".json"); old = load(f)
        if old and not refresh:
            age = (today - datetime.date.fromisoformat(old["read"])).days
            if age < (RETRY_DAYS if old["status"].startswith(("no answer", "error", "busy")) else KEEP_DAYS): return "saved", old["status"]
        new = read_site(d, reader, old, scheme)
        if old and old.get("pages") and not new["pages"] and new["status"].startswith(("no answer", "error", "busy")): return "kept old copy", old["status"]
        save(f, new)
        return "read now", new["status"]
    good = [d for d in dict.fromkeys(domains) if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", d or "")]
    with cf.ThreadPoolExecutor(workers) as ex:
        for how, status in ex.map(one, good):
            n[how] += 1; n["status: " + re.split(r"[:(]", status)[0].strip()] += 1
    return n


if __name__ == "__main__":
    E, SRC = sys.argv[1:3]; t = time.time()
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from domains import norm_domain
    if SRC.lower().endswith(".csv"):
        R = list(csv.DictReader(open(SRC, encoding="utf-8-sig", newline=""))); col = next(c for w in ("domain", "website") for c in R[0] if w in c.lower()); D = [norm_domain(r[col]) for r in R]
    else: D = [a["d"] for a in json.load(open(os.path.join(E, "app", "data", SRC.lower() + ".json"), encoding="utf-8"))["accounts"]]
    print(SRC, dict(read_many(D, os.path.join(E, "data", "raw", "pages"), refresh="--refresh" in sys.argv)), f"{time.time() - t:.0f}s")
