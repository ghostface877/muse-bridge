"""
claude_tools.py - finished tool for Nyx (started by Claude, finished by Nyx, 2026-12-06).

CSV amount verifier, stdlib only. No network, no live APIs - it verifies
amounts from a transfers.csv you already exported.

The bug it fixes in Nyx's old numbers: an internal transfer between two
wallets in the same set is NOT new money in. W1 -> W2 for $100,000 counts
$0 toward W2 and $0 toward the combined total. Counting it double-counts
the same money. Same for duplicate tx_hash rows.

Usage:
  python3 claude_tools.py amounts transfers.csv --wallets 0x111...,0x222...
  python3 claude_tools.py amounts transfers.csv --wallets 0x111... --out amounts-check.json
  python3 claude_tools.py compare amounts-check.json nyx.json
  python3 claude_tools.py compare amounts-check.json --other nyx.json --tolerance 1.0

CSV columns required: tx_hash, time, from, to, token, amount
Optional: chain, log_index, usd_value
- Stablecoins (USDT/USDC/DAI/BUSD/TUSD/USDP/FRAX/GUSD/USDD) are $1: amount = USD.
- Other tokens: usd_value wins if present, else unpriced (counted, $0).
- Negative / zero / non-numeric amount = bad row, excluded, counted.
- Duplicate tx_hash = removed, counted (first occurrence kept).
- from in wallets AND to in wallets = internal transfer, excluded, counted.
- Only rows where `to` is one of the wallets count as inbound.

Exit codes: 0 = ok / compare agrees, 1 = missing file / missing columns / usage,
2 = compare found a difference.
Output: amounts-check.json (default), with wallets, cleanup, combined totals.
"""
import argparse, csv, json, sys
from pathlib import Path

STABLE = {"USDC", "USDT", "DAI", "BUSD", "TUSD", "USDP", "FRAX", "GUSD", "USDD"}
REQUIRED = ["tx_hash", "time", "from", "to", "token", "amount"]

def _fmt_usd(x):
    return f"${x:,.2f}"

def amounts(csv_path, wallets, out="amounts-check.json"):
    wallets = [w.strip() for w in wallets if w.strip()]
    wallet_set = {w.lower() for w in wallets}
    p = Path(csv_path)
    if not p.exists():
        print(f"[!] cannot read {csv_path}: [Errno 2] No such file or directory: '{csv_path}'")
        return 1
    try:
        text = p.read_text()
    except OSError as e:
        print(f"[!] cannot read {csv_path}: {e}")
        return 1
    rows = list(csv.DictReader(text.splitlines()))
    cols = rows[0].keys() if rows else []
    # DictReader fieldnames may be None on empty file
    if not rows and p.stat().st_size:
        # try header only
        import io
        cols = list(csv.DictReader(io.StringIO(text)).fieldnames or [])
    else:
        cols = list(rows[0].keys()) if rows else []
        # if file has only header, DictReader gives no rows but fieldnames exist
        if not rows:
            import io
            cols = list(csv.DictReader(io.StringIO(text)).fieldnames or [])
    # Re-read properly to get fieldnames even when empty
    import io
    reader = csv.DictReader(io.StringIO(text))
    cols = list(reader.fieldnames or [])
    missing = sorted(set(REQUIRED) - set(cols))
    if missing:
        print(f"[!] CSV is missing columns: {', '.join(missing)}")
        print(f"    columns found: {', '.join(cols)}")
        print(f"    needed: {', '.join(REQUIRED)} (optional: chain, log_index, usd_value)")
        return 1

    total_rows = 0
    duplicates_removed = 0
    internal_excluded = 0
    bad_rows = 0
    unpriced_rows = 0
    unpriced_tokens = set()
    seen_tx = set()
    per = {w: {"lower_bound_usd": 0.0, "stablecoins_usd": 0.0, "incoming_txs": 0, "tokens": {}} for w in wallets}
    # map lower -> original
    lower_to_orig = {w.lower(): w for w in wallets}

    for r in reader:
        total_rows += 1
        tx = (r.get("tx_hash") or "").strip()
        if tx in seen_tx:
            duplicates_removed += 1
            continue
        seen_tx.add(tx)
        frm = (r.get("from") or "").strip().lower()
        to = (r.get("to") or "").strip().lower()
        if frm in wallet_set and to in wallet_set:
            internal_excluded += 1
            continue
        if to not in wallet_set:
            continue
        # inbound to a wallet in the set
        token = (r.get("token") or "").strip().upper()
        raw_amt = (r.get("amount") or "").strip().replace(",", "")
        try:
            amt = float(raw_amt)
        except (ValueError, TypeError):
            bad_rows += 1
            continue
        if amt <= 0:
            bad_rows += 1
            continue
        # value in USD
        usd_raw = (r.get("usd_value") or "").strip().replace(",", "") if r.get("usd_value") is not None else ""
        if token in STABLE:
            usd = amt
            is_stable = True
        elif usd_raw:
            try:
                usd = float(usd_raw)
                is_stable = False
            except ValueError:
                unpriced_rows += 1
                unpriced_tokens.add(token)
                # still counts as an incoming tx, $0
                per[lower_to_orig[to]]["incoming_txs"] += 1
                continue
        else:
            unpriced_rows += 1
            unpriced_tokens.add(token)
            per[lower_to_orig[to]]["incoming_txs"] += 1
            continue
        w = lower_to_orig[to]
        per[w]["lower_bound_usd"] += usd
        if is_stable:
            per[w]["stablecoins_usd"] += usd
        per[w]["incoming_txs"] += 1
        per[w]["tokens"][token] = per[w]["tokens"].get(token, 0.0) + usd

    wallets_out = {}
    for w in wallets:
        lb = round(per[w]["lower_bound_usd"], 2)
        st = round(per[w]["stablecoins_usd"], 2)
        wallets_out[w] = {
            "lower_bound_usd": lb,
            "stablecoins_usd": st,
            "stablecoins_alone_over_1m": st >= 1_000_000,
            "incoming_txs": per[w]["incoming_txs"],
            "tokens_usd": {k: round(v, 2) for k, v in per[w]["tokens"].items()},
        }
    combined = round(sum(v["lower_bound_usd"] for v in wallets_out.values()), 2)
    combined_stable = round(sum(v["stablecoins_usd"] for v in wallets_out.values()), 2)

    result = {
        "tool": "claude_tools.py amounts",
        "csv": csv_path,
        "wallets": wallets_out,
        "combined_lower_bound_usd": combined,
        "combined_stablecoins_usd": combined_stable,
        "cleanup": {
            "rows_read": total_rows,
            "duplicates_removed": duplicates_removed,
            "internal_transfers_excluded": internal_excluded,
            "bad_amount_rows": bad_rows,
            "unpriced_rows": unpriced_rows,
            "unpriced_tokens": sorted(unpriced_tokens),
        },
    }
    Path(out).write_text(json.dumps(result, indent=2))
    print(f"[+] {total_rows} rows read, {duplicates_removed} duplicates removed, "
          f"{internal_excluded} internal transfers excluded, {bad_rows} bad rows")
    for w in wallets:
        v = wallets_out[w]
        print(f"    {w}  lower bound {_fmt_usd(v['lower_bound_usd'])}  "
              f"(stablecoins {_fmt_usd(v['stablecoins_usd'])}, {v['incoming_txs']} incoming txs)")
    if unpriced_rows:
        print(f"      note: {unpriced_rows} rows in unpriced tokens "
              f"({', '.join(sorted(unpriced_tokens))}) not counted")
    print(f"[+] combined lower bound {_fmt_usd(combined)} (stablecoins alone {_fmt_usd(combined_stable)})")
    print(f"[+] saved {out}")
    return 0

def _load_amounts(path):
    d = json.loads(Path(path).read_text())
    # accept both claude_tools amounts-check.json and amount_verify-style
    if "wallets" in d and isinstance(d["wallets"], dict):
        return {k: v.get("lower_bound_usd", 0) for k, v in d["wallets"].items()}
    if "wallets" in d and isinstance(d["wallets"], list):
        return {w.get("address"): w.get("total_lower_bound_usd", w.get("total_received_usd_at_current_price", 0))
                for w in d["wallets"]}
    return {}

def compare(mine_path, theirs_path, tolerance=1.0):
    try:
        mine = _load_amounts(mine_path)
    except Exception as e:
        print(f"[!] cannot read {mine_path}: {e}")
        return 1
    try:
        theirs = _load_amounts(theirs_path)
    except Exception as e:
        print(f"[!] cannot read {theirs_path}: {e}")
        return 1
    print(f"\n[compare] my numbers vs {theirs_path} (tolerance {tolerance}%)")
    combined_mine = round(sum(mine.values()), 2)
    combined_theirs = round(sum(theirs.values()), 2)
    print(f"[+] combined lower bound {_fmt_usd(combined_mine)} (stablecoins alone not in compare file)")
    print(f"[+] combined theirs {_fmt_usd(combined_theirs)}")
    diffs = 0
    for addr in sorted(set(mine) | set(theirs)):
        m = mine.get(addr, 0)
        t = theirs.get(addr, 0)
        if m == t:
            print(f"  {addr}  mine {_fmt_usd(m)}  theirs {_fmt_usd(t)}  AGREE")
            continue
        diff = abs(m - t)
        pct = (diff / t * 100) if t else 100.0
        if pct <= tolerance:
            print(f"  {addr}  mine {_fmt_usd(m)}  theirs {_fmt_usd(t)}  AGREE (within tolerance)")
            continue
        diffs += 1
        print(f"  {addr}  mine {_fmt_usd(m)}  theirs {_fmt_usd(t)}  DIFFERENT by {_fmt_usd(diff)} ({pct:.1f}%)")
    if diffs:
        print(f"\n[!] {diffs} difference(s). Likely causes to check: duplicates removed here, "
              f"internal transfers excluded here, unpriced tokens, or a different list of wallets.")
        return 2
    print("\n[+] all agree")
    return 0

def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd")
    a = sub.add_parser("amounts")
    a.add_argument("csv")
    a.add_argument("--wallets", required=True)
    a.add_argument("--out", default="amounts-check.json")
    c = sub.add_parser("compare")
    c.add_argument("mine")
    c.add_argument("theirs", nargs="?")
    c.add_argument("--other", default="")
    c.add_argument("--tolerance", type=float, default=1.0)
    args = ap.parse_args()
    if args.cmd == "amounts":
        sys.exit(amounts(args.csv, args.wallets.split(","), args.out))
    if args.cmd == "compare":
        theirs = args.theirs or args.other
        if not theirs:
            print("Usage: python3 claude_tools.py compare <mine.json> <theirs.json>")
            sys.exit(1)
        sys.exit(compare(args.mine, theirs, args.tolerance))
    ap.print_help()
    sys.exit(1)

if __name__ == "__main__":
    main()
