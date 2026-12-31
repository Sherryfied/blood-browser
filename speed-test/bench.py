"""Home page test: our reader, Blood Browser and Chrome on the same sites, same machine, eight at a time, three rounds in turning order.
Only numbers are kept in result.json, no page text."""
import concurrent.futures as cf, json, os, re, subprocess, sys, time, urllib.parse, urllib.robotparser
import webread as W
J, LIMIT = 8, 30
BLOCK = re.compile(r"access denied|just a moment|verify (?:that )?you are (?:a )?human|are you a robot|attention required|request blocked|enable javascript and cookies|captcha|403 forbidden|pardon our interruption", re.I)
words = lambda t: set(re.findall(r"[a-z]{4,}", t.lower()))


def allowed(u):
    try:
        r = W.Reader(tries=2).get(u + "robots.txt"); p = urllib.robotparser.RobotFileParser()
        p.parse(W.decode(r).splitlines() if r.status == 200 and "html" not in r.ctype else [])
        return u, p.can_fetch("*", u) and p.can_fetch(W.AGENT, u) and p.can_fetch("BloodBrowser", u)
    except Exception as e: return u, type(e).__name__ + ": " + str(e)[:60]


def ours(S):
    R = W.Reader()
    def one(u):
        t = time.time()
        try: r = R.get(u); return u, dict(status=r.status, text=W.text_of(W.decode(r)) if r.status == 200 else "", err="", s=time.time() - t)
        except Exception as e: return u, dict(status=0, text="", err=str(e)[:80], s=time.time() - t)
    with cf.ThreadPoolExecutor(J) as ex: return dict(ex.map(one, S))


def parse(out):
    """one JSON object per line; only a real newline ends a line, because page text may hold other line-break characters"""
    L = []
    for x in out.split("\n"):
        if not x.startswith("{"): continue
        try: L.append(json.loads(x))
        except ValueError: NOTE["blood_bad_lines"] = NOTE.get("blood_bad_lines", 0) + 1
    return L


def blood(S):
    open("run.txt", "w").write("\n".join(S) + "\n")
    p = subprocess.run(["blood-browser", "text", "--urls-file", "run.txt", "-j", str(J), "--timeout-ms", str(LIMIT * 1000), "--json"], capture_output=True, text=True, timeout=600)
    L = parse(p.stdout)
    NOTE.setdefault("blood_exit", []).append(p.returncode); NOTE["blood_lines"] = len(L); NOTE["blood_stderr"] = p.stderr[-1500:]
    NOTE["blood_shape"] = [{k: (type(v).__name__, str(v)[:80]) for k, v in x.items()} for x in L[:2]] + [str(x)[:400] for x in L if "error" in str(x)[:300]][:3]
    out = {}
    for n, x in enumerate(L):
        d = x.get("result") if isinstance(x.get("result"), dict) else x
        t = next((d[k] for k in ("content", "text", "data", "output") if isinstance(d.get(k), str)), None)
        if t is None: t = max((v for k, v in d.items() if isinstance(v, str) and k not in ("url", "final_url", "error", "message")), key=len, default="")
        u = x.get("url") or x.get("input") or ""
        u = u if u in S else S[n] if len(L) == len(S) else u
        out[u] = dict(status=d.get("status") or d.get("status_code") or d.get("http_status") or None, text=t, err=str(x.get("error") or "")[:120])
    return out


def chrome(S):
    import asyncio
    from playwright.async_api import async_playwright
    async def go():
        out, sem = {}, asyncio.Semaphore(J)
        async with async_playwright() as p:
            b = await p.chromium.launch(channel="chrome")
            async def one(u):
                async with sem:
                    c = await b.new_context(); g = await c.new_page()
                    try:
                        r = await g.goto(u, wait_until="domcontentloaded", timeout=LIMIT * 1000)
                        try: await g.wait_for_load_state("networkidle", timeout=5000)
                        except Exception: pass
                        out[u] = dict(status=r.status if r else 0, text=await g.inner_text("body", timeout=5000), err="")
                    except Exception as e: out[u] = dict(status=0, text="", err=str(e).splitlines()[0][:80])
                    finally: await c.close()
            await asyncio.gather(*(one(u) for u in S)); await b.close()
        return out
    return asyncio.run(go())


def good(x): return bool(x) and len(x["text"].strip()) >= 200 and x["status"] in (None, 200) and not (len(x["text"]) < 3000 and BLOCK.search(x["text"]))


NOTE, T = {}, dict(ours=ours, blood=blood, chrome=chrome)
if __name__ == "__main__":
    ALL = open("sites.txt").read().split()
    with cf.ThreadPoolExecutor(8) as ex: A = dict(ex.map(allowed, ALL))
    S = [u for u in ALL if A[u] is not False]
    rounds, runs, names = [], [], list(T)
    for r in range(3):
        for k in names[r:] + names[:r]:
            t = time.time()
            try: X = T[k](S); e = ""
            except Exception as x: X, e = {}, type(x).__name__ + ": " + str(x)[:300]
            rounds.append(dict(round=r + 1, tool=k, seconds=round(time.time() - t, 1), opened=sum(good(X.get(u)) for u in S), error=e)); runs.append((k, X)); print(rounds[-1], flush=True); time.sleep(5)
    best = {k: {u: max((X.get(u) or dict(status=0, text="", err="missing") for n, X in runs if n == k), key=lambda x: (good(x), len(x["text"]))) for u in S} for k in T}
    hits = {k: {u: sum(good(X.get(u)) for n, X in runs if n == k) for u in S} for k in T}
    site = {}
    for u in S:
        ref = words(best["chrome"][u]["text"]) if good(best["chrome"][u]) else set()
        site[u] = {k: dict(ok=hits[k][u], chars=len(best[k][u]["text"]), status=best[k][u]["status"], err=best[k][u]["err"], cover=round(len(ref & words(best[k][u]["text"])) / len(ref), 3) if len(ref) >= 20 else None) for k in T}
    ver = subprocess.run(["blood-browser", "--version"], capture_output=True, text=True).stdout.strip()
    json.dump(dict(version=ver, cpus=os.cpu_count(), sites=len(ALL), robots_no=[u for u in ALL if A[u] is False], rounds=rounds, note=NOTE, site=site), open("result.json", "w"), indent=1)
