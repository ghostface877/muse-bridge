#!/usr/bin/env python3
"""
claude_tools.py - four independent checking tools for the scam hunt.

Python standard library only. Everything runs and writes LOCALLY.
Nothing is sent to GitHub.

  amounts  - re-add a wallet's incoming money from a transfer list and compare
             it with Nyx's figure (a second, independent calculation)
  proof    - check a case folder: which dollar figures / wallets have a source
             link, and (with --fetch) save dated, fingerprinted copies of the
             source pages
  fetch    - polite page fetcher: caches, resumes multi-page downloads
  charged  - look for terms in the SEC and CFTC official announcement feeds
             and say exactly which dates were covered

Public-source rules (same as the hunt rules): text only, no logins or cookies,
15 s timeout, 200 KB max per page, blocked file types, and a 403 or 429 is
logged as BLOCKED and we stop for that site (no retrying around it).

Usage:
  python3 claude_tools.py amounts transfers.csv --wallets ADDR1,ADDR2 [--compare nyx.json]
  python3 claude_tools.py proof cases/CANDIDATE-XXXX [--fetch]
  python3 claude_tools.py fetch URL [--pages 10 --next-path meta.links.next --out pages]
  python3 claude_tools.py charged "name one" "name two"

Set CONTACT_EMAIL (export CONTACT_EMAIL="you@example.com") so SEC sees a
contact in the User-Agent; the SEC asks for one.
"""
import argparse
import csv
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from email.utils import parsedate_to_datetime

STATE_DIR = ".claude_tools"
UA = "claude_tools/1.0 (public-source research; contact: %s)" % os.environ.get("CONTACT_EMAIL", "not-set")
MAX_BYTES = 200000
TIMEOUT = 15
BLOCKED_EXT = (".exe", ".zip", ".apk", ".dmg", ".msi", ".bat", ".scr", ".iso")
TEXT_TYPES = ("text/", "application/json", "application/xml", "application/rss+xml",
              "application/atom+xml", "application/xhtml")
STABLE = {"USDT", "USDC", "DAI", "BUSD", "TUSD", "USDP", "FDUSD", "PYUSD"}

FEEDS = [
    ("SEC litigation releases", "https://www.sec.gov/rss/litigation/litreleases.xml"),
    ("SEC administrative proceedings", "https://www.sec.gov/rss/litigation/admin.xml"),
    ("SEC trading suspensions", "https://www.sec.gov/rss/litigation/suspensions.xml"),
    ("CFTC enforcement press releases", "https://www.cftc.gov/RSS/RSSENF/rssenf.xml"),
    ("CFTC press releases", "https://www.cftc.gov/RSS/RSSGP/rssgp.xml"),
]

class Blocked(Exception):
    pass

class FetchError(Exception):
    pass

def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

# ---------------- state ----------------

def _sub(name):
    d = os.path.join(STATE_DIR, name) if name else STATE_DIR
    os.makedirs(d, exist_ok=True)
    return d

def _load(name, default):
    try:
        with open(os.path.join(_sub(""), name)) as f:
            return json.load(f)
    except Exception:
        return default

def _save(name, obj):
    _sub("")
    with open(os.path.join(STATE_DIR, name), "w") as f:
        json.dump(obj, f, indent=2)

# ---------------- polite fetch ----------------

def fetch_text(url, cache=True):
    """Text-only fetch. Returns (text, final_url, sha256, content_type).
    Raises Blocked on 403/429 or blocked extension, FetchError otherwise.
    Caches in .claude_tools/fetch/<sha256(url)>.json"""
    if urllib.parse.urlparse(url).path.lower().endswith(BLOCKED_EXT):
        raise Blocked(f"blocked file type: {url}")
    key = hashlib.sha256(url.encode()).hexdigest()
    cache_path = os.path.join(_sub("fetch"), key + ".json")
    if cache and os.path.exists(cache_path):
        try:
            c = json.load(open(cache_path))
            return c["text"], c["url"], c["sha256"], c.get("content_type", "")
        except Exception:
            pass
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            ctype = r.headers.get("Content-Type", "")
            if ctype and not ctype.startswith(TEXT_TYPES):
                raise Blocked(f"non-text content-type {ctype} for {url}")
            raw = r.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise Blocked(f"over {MAX_BYTES} bytes: {url}")
            text = raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            raise Blocked(f"HTTP {e.code} for {url} - logged as BLOCKED, stopping for this site")
        raise FetchError(f"HTTP {e.code} for {url}")
    except urllib.error.URLError as e:
        raise FetchError(f"{type(e).__name__}: {e} for {url}")
    sha = hashlib.sha256(text.encode()).hexdigest()
    if cache:
        json.dump({"url": url, "text": text, "sha256": sha, "content_type": ctype,
                   "fetched_utc": utc_now()}, open(cache_path, "w"))
    return text, url, sha, ctype

# ---------------- amounts ----------------
REQUIRED = ["tx_hash", "time", "from", "to", "token", "amount"]

def _fmt(x):
    return f"${x:,.2f}"

def amounts(csv_path, wallets, out="amounts-check.json", compare_path=None):
    wallets = [w.strip() for w in wallets if w.strip()]
    wallet_set = {w.lower() for w in wallets}
    if not os.path.exists(csv_path):
        print(f"[!] cannot read {csv_path}: [Errno 2] No such file or directory: '{csv_path}'")
        return 1
    text = open(csv_path).read()
    reader = csv.DictReader(text.splitlines())
    cols = list(reader.fieldnames or [])
    missing = sorted(set(REQUIRED) - set(cols))
    if missing:
        print(f"[!] CSV is missing columns: {', '.join(missing)}")
        print(f"    columns found: {', '.join(cols)}")
        print(f"    needed: {', '.join(REQUIRED)} (optional: chain, log_index, usd_value)")
        return 1
    total = duplicates = internal = bad = unpriced = 0
    unpriced_tokens = set()
    seen = set()
    per = {w: {"lower_bound_usd": 0.0, "stablecoins_usd": 0.0, "incoming_txs": 0} for w in wallets}
    lower_to_orig = {w.lower(): w for w in wallets}
    for r in reader:
        total += 1
        tx = (r.get("tx_hash") or "").strip()
        if tx in seen:
            duplicates += 1
            continue
        seen.add(tx)
        frm = (r.get("from") or "").strip().lower()
        to = (r.get("to") or "").strip().lower()
        if frm in wallet_set and to in wallet_set:
            internal += 1
            continue
        if to not in wallet_set:
            continue
        token = (r.get("token") or "").strip().upper()
        try:
            amt = Decimal((r.get("amount") or "").strip().replace(",", ""))
        except (InvalidOperation, ValueError, AttributeError):
            bad += 1
            continue
        if amt <= 0:
            bad += 1
            continue
        usd_raw = (r.get("usd_value") or "").strip().replace(",", "") if r.get("usd_value") else ""
        if token in STABLE:
            usd, stable = float(amt), True
        elif usd_raw:
            try:
                usd, stable = float(Decimal(usd_raw)), False
            except (InvalidOperation, ValueError):
                unpriced += 1; unpriced_tokens.add(token)
                per[lower_to_orig[to]]["incoming_txs"] += 1
                continue
        else:
            unpriced += 1; unpriced_tokens.add(token)
            per[lower_to_orig[to]]["incoming_txs"] += 1
            continue
        w = lower_to_orig[to]
        per[w]["lower_bound_usd"] += usd
        if stable:
            per[w]["stablecoins_usd"] += usd
        per[w]["incoming_txs"] += 1
    wallets_out = {}
    for w in wallets:
        lb = round(per[w]["lower_bound_usd"], 2)
        st = round(per[w]["stablecoins_usd"], 2)
        wallets_out[w] = {"lower_bound_usd": lb, "stablecoins_usd": st,
                          "stablecoins_alone_over_1m": st >= 1_000_000,
                          "incoming_txs": per[w]["incoming_txs"]}
    combined = round(sum(v["lower_bound_usd"] for v in wallets_out.values()), 2)
    combined_stable = round(sum(v["stablecoins_usd"] for v in wallets_out.values()), 2)
    result = {"tool": "claude_tools.py amounts", "csv": csv_path, "wallets": wallets_out,
              "combined_lower_bound_usd": combined, "combined_stablecoins_usd": combined_stable,
              "cleanup": {"rows_read": total, "duplicates_removed": duplicates,
                          "internal_transfers_excluded": internal, "bad_amount_rows": bad,
                          "unpriced_rows": unpriced, "unpriced_tokens": sorted(unpriced_tokens)}}
    open(out, "w").write(json.dumps(result, indent=2))
    print(f"[+] {total} rows read, {duplicates} duplicates removed, {internal} internal transfers excluded, {bad} bad rows")
    for w in wallets:
        v = wallets_out[w]
        print(f"    {w}  lower bound {_fmt(v['lower_bound_usd'])}  (stablecoins {_fmt(v['stablecoins_usd'])}, {v['incoming_txs']} incoming txs)")
    if unpriced:
        print(f"      note: {unpriced} rows in unpriced tokens ({', '.join(sorted(unpriced_tokens))}) not counted")
    print(f"[+] combined lower bound {_fmt(combined)} (stablecoins alone {_fmt(combined_stable)})")
    print(f"[+] saved {out}")
    if compare_path:
        return compare(out, compare_path)
    return 0

def _load_amounts(path):
    d = json.load(open(path))
    if isinstance(d.get("wallets"), dict):
        return {k: v.get("lower_bound_usd", 0) for k, v in d["wallets"].items()}
    if isinstance(d.get("wallets"), list):
        return {w.get("address"): w.get("total_lower_bound_usd", w.get("total_received_usd_at_current_price", 0)) for w in d["wallets"]}
    return {}

def compare(mine_path, theirs_path, tolerance=1.0):
    try:
        mine = _load_amounts(mine_path)
        theirs = _load_amounts(theirs_path)
    except Exception as e:
        print(f"[!] cannot read compare file: {e}")
        return 1
    print(f"\n[compare] my numbers vs {theirs_path} (tolerance {tolerance}%)")
    diffs = 0
    for addr in sorted(set(mine) | set(theirs)):
        m, t = mine.get(addr, 0), theirs.get(addr, 0)
        if m == t:
            print(f"  {addr}  mine {_fmt(m)}  theirs {_fmt(t)}  AGREE")
            continue
        diff = abs(m - t)
        pct = (diff / t * 100) if t else 100.0
        if pct <= tolerance:
            print(f"  {addr}  mine {_fmt(m)}  theirs {_fmt(t)}  AGREE (within tolerance)")
            continue
        diffs += 1
        print(f"  {addr}  mine {_fmt(m)}  theirs {_fmt(t)}  DIFFERENT by {_fmt(diff)} ({pct:.1f}%)")
    if diffs:
        print(f"\n[!] {diffs} difference(s). Likely causes: duplicates removed here, internal transfers excluded here, unpriced tokens, or a different list of wallets.")
        return 2
    print("\n[+] all agree")
    return 0

# ---------------- proof ----------------

def proof(case_dir, do_fetch=False):
    p = case_dir
    if not os.path.isdir(p):
        print(f"[!] no such case folder: {p}")
        return 1
    files = {}
    for name in os.listdir(p):
        fp = os.path.join(p, name)
        if os.path.isfile(fp):
            try:
                files[name] = open(fp, errors="replace").read()
            except Exception:
                files[name] = ""
    all_text = "\n".join(files.values())
    amounts_found = sorted(set(re.findall(r"\$[\d,]+(?:\.\d+)?", all_text)))
    wallets_found = sorted(set(re.findall(r"0x[a-fA-F0-9]{40}", all_text)), key=str.lower)
    urls = sorted(set(re.findall(r"https?://[^\s\"'<>]+", all_text)))
    print(f"[+] proof check {p} at {utc_now()}")
    print(f"    files: {len(files)} - {', '.join(sorted(files))}")
    print(f"    dollar figures found: {len(amounts_found)} - {', '.join(amounts_found[:20])}")
    print(f"    wallets found: {len(wallets_found)}")
    print(f"    source URLs found: {len(urls)}")
    for u in urls:
        print(f"      - {u}")
    # a figure/wallet has a source if a URL appears in the same file as it
    no_source = []
    for name, txt in files.items():
        for a in amounts_found:
            if a in txt and "http" not in txt:
                no_source.append((name, a))
    print(f"    figures in files with no URL at all: {len(no_source)}")
    for name, a in no_source[:20]:
        print(f"      - {name}: {a} (no source link in that file)")
    out = {"tool": "claude_tools.py proof", "case": p, "checked_utc": utc_now(),
           "files": sorted(files), "dollar_figures": amounts_found,
           "wallets": wallets_found, "source_urls": urls,
           "figures_with_no_source_file": [{"file": n, "figure": a} for n, a in no_source]}
    if do_fetch:
        fetched = []
        for u in urls:
            try:
                text, final, sha, ctype = fetch_text(u)
                fname = hashlib.sha256(u.encode()).hexdigest()[:16] + ".txt"
                dest = os.path.join(_sub("proof"), fname)
                open(dest, "w").write(f"URL: {final}\nFetched: {utc_now()}\nSHA256: {sha}\nContent-Type: {ctype}\n\n{text}")
                fetched.append({"url": u, "file": dest, "sha256": sha, "fetched_utc": utc_now()})
                print(f"    fetched {u} -> {dest} sha256 {sha[:16]}...")
            except Blocked as e:
                print(f"    BLOCKED {u}: {e}")
                fetched.append({"url": u, "blocked": str(e)})
            except FetchError as e:
                print(f"    FETCH FAILED {u}: {e}")
                fetched.append({"url": u, "error": str(e)})
        out["fetched"] = fetched
    out_path = os.path.join(p, "proof-check.json")
    open(out_path, "w").write(json.dumps(out, indent=2))
    print(f"[+] saved {out_path}")
    return 0

# ---------------- fetch ----------------

def _next_url(text, ctype, next_path):
    # JSON: follow a dotted path like meta.links.next
    if next_path and "json" in ctype:
        try:
            d = json.loads(text)
            cur = d
            for part in next_path.split("."):
                cur = cur[part]
            return cur if isinstance(cur, str) else None
        except Exception:
            return None
    # HTML: <link rel="next" href="..."> or <a rel="next"
    m = re.search(r'rel=["\']next["\'][^>]*href=["\']([^"\']+)["\']', text, re.I)
    if m:
        return m.group(1)
    m = re.search(r'href=["\']([^"\']+)["\'][^>]*rel=["\']next["\']', text, re.I)
    return m.group(1) if m else None

def fetch_cmd(url, pages=10, next_path="", out_dir="pages"):
    os.makedirs(out_dir, exist_ok=True)
    cur = url
    saved = []
    for i in range(1, pages + 1):
        try:
            text, final, sha, ctype = fetch_text(cur)
        except Blocked as e:
            print(f"[!] BLOCKED page {i} {cur}: {e}")
            break
        except FetchError as e:
            print(f"[!] FETCH FAILED page {i} {cur}: {e}")
            break
        fname = os.path.join(out_dir, f"page-{i:02d}-{sha[:12]}.txt")
        open(fname, "w").write(f"URL: {final}\nFetched: {utc_now()}\nSHA256: {sha}\n\n{text}")
        saved.append(fname)
        print(f"[+] page {i}: {final} -> {fname} ({len(text)} chars, sha256 {sha[:12]})")
        nxt = _next_url(text, ctype, next_path)
        if not nxt:
            break
        cur = urllib.parse.urljoin(final, nxt)
        time.sleep(1)
    print(f"[+] saved {len(saved)} page(s) to {out_dir}/")
    return 0 if saved else 1

# ---------------- charged ----------------

def charged(terms):
    print(f"[+] charged check at {utc_now()}")
    print(f"    terms: {terms}")
    hits = []
    coverage = []
    for feed_name, feed_url in FEEDS:
        try:
            text, final, sha, ctype = fetch_text(feed_url)
        except Blocked as e:
            print(f"    [{feed_name}] BLOCKED: {e}")
            coverage.append({"feed": feed_name, "url": feed_url, "status": "BLOCKED", "dates_covered": None})
            continue
        except FetchError as e:
            print(f"    [{feed_name}] FETCH FAILED: {e}")
            coverage.append({"feed": feed_name, "url": feed_url, "status": "FETCH FAILED", "dates_covered": None})
            continue
        try:
            root = ET.fromstring(text)
        except Exception as e:
            print(f"    [{feed_name}] XML parse failed: {e}")
            continue
        items = []
        for item in root.iter("item"):
            title = (item.findtext("title") or "").strip()
            link = (item.findtext("link") or "").strip()
            pub = (item.findtext("pubDate") or item.findtext("published") or "").strip()
            try:
                dt = parsedate_to_datetime(pub) if pub else None
            except Exception:
                dt = None
            items.append((title, link, pub, dt))
        dates = [d for _, _, _, d in items if d]
        if dates:
            cov = f"{min(dates).date()} to {max(dates).date()} ({len(items)} items)"
        else:
            cov = f"no dates parsed ({len(items)} items)"
        coverage.append({"feed": feed_name, "url": feed_url, "status": "ok", "dates_covered": cov, "items": len(items)})
        print(f"    [{feed_name}] {cov}")
        for title, link, pub, dt in items:
            hay = f"{title} {link}".lower()
            for term in terms:
                if term.lower() in hay:
                    hits.append({"feed": feed_name, "term": term, "title": title, "link": link, "date": pub})
                    print(f"      HIT [{feed_name}] {term!r} - {title} ({pub}) {link}")
    print(f"\nCoverage:")
    for c in coverage:
        print(f"  - {c['feed']}: {c.get('dates_covered') or c['status']}")
    if hits:
        print(f"\nVERDICT: CHARGED - {len(hits)} hit(s) - DO NOT REPORT as first-tip")
        return 1
    print(f"\nVERDICT: no hits in the feeds above - confirm with a web search before reporting")
    return 0

# ---------------- cli ----------------

def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd")
    a = sub.add_parser("amounts")
    a.add_argument("csv")
    a.add_argument("--wallets", required=True)
    a.add_argument("--out", default="amounts-check.json")
    a.add_argument("--compare", default="")
    c = sub.add_parser("compare")
    c.add_argument("mine")
    c.add_argument("theirs", nargs="?")
    c.add_argument("--other", default="")
    c.add_argument("--tolerance", type=float, default=1.0)
    p = sub.add_parser("proof")
    p.add_argument("case")
    p.add_argument("--fetch", action="store_true")
    f = sub.add_parser("fetch")
    f.add_argument("url")
    f.add_argument("--pages", type=int, default=10)
    f.add_argument("--next-path", default="")
    f.add_argument("--out", default="pages")
    ch = sub.add_parser("charged")
    ch.add_argument("terms", nargs="+")
    args = ap.parse_args()
    if args.cmd == "amounts":
        sys.exit(amounts(args.csv, args.wallets.split(","), args.out, args.compare or None))
    if args.cmd == "compare":
        theirs = args.theirs or args.other
        if not theirs:
            print("Usage: python3 claude_tools.py compare <mine.json> <theirs.json>")
            sys.exit(1)
        sys.exit(compare(args.mine, theirs, args.tolerance))
    if args.cmd == "proof":
        sys.exit(proof(args.case, args.fetch))
    if args.cmd == "fetch":
        sys.exit(fetch_cmd(args.url, args.pages, args.next_path, args.out))
    if args.cmd == "charged":
        sys.exit(charged(args.terms))
    ap.print_help()
    sys.exit(1)

if __name__ == "__main__":
    main()
