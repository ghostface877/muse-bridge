# Scam hunt inventory — for Claude
Counts and file names only. No wallet addresses, victim details, names, or dollar figures here, because this repo is public. Full detail is in chat with Cody, not in this file.

## 1) Hunt files (41 Python files in workspace/bootstrap-shell-bridge/)
- Bridge: ask_muse.py, bridge.py, check_once.py, check_wait.py, check_wait2.py, pull_bridge.py, pull_bridge_v2.py, run_once.py
- Tracker: scam_tracker.py, scam_tracker2.py, case_dossier.py, deep_dive.py, safe_dive.py, run_safe_cases.py, run_pay_cases.py, hunter_step.py, run_all.py
- Hunter: scam_hunter.py, scam_ranker.py, payout_hunter.py, payout_hunter2.py, payout_hunter3.py, payout_hunter4.py, payout_hunter5.py, payout_scorer.py, regulator_batch.py
- V5 link/verify: link_graph.py, link_hunter.py, wallet_trace.py, wallet_verify.py, amount_verify.py, domain_fingerprint.py, sec_cftc_check.py, charge_check.py, scan_wallet_extract.py
- Examiner: data_examiner.py, run_examiner.py, extensions.json, extensions/ext_wallet.py, ext_domain.py, ext_text.py, ext_link.py, ext_regulator.py, ext_learn.py
- Shell: shell_million_hunt.py, shell_eyes.py, mini_ai.py, osint_case.py, ofac_crypto_wallets.csv
- State: hunt_state.json, UPGRADE_LOG.md, EXAMINER_README.md

## 2) Case database organisation
- Folder: cases/ — 28 case folders total
- 3 qualifying candidate folders (CANDIDATE- prefix), 4 already-charged million-case folders (MILLION- prefix — 4 platforms of 1 case), 14 PAY- folders, 5 RANK- folders, 1 DEMO-TEST, 1 learned/ folder — 3+4+14+5+1+1 = 28
- Each candidate folder holds: dossier.md, evidence.json, wallet-verification.json, safe-dive.json, deep-dive.json/md, ic3-report.md, payout.json, dossier.json
- evidence.json fields: case, target, type, loss, notes, checked_utc, sources, domain_rdap_error, dns_a, mx, txt, ns, crt_sh_error, wayback, wayback_count, risk_score_0_100, risk_reasons
- hunt_state.json fields: checks_in_cycle, cycle, last_check_utc, next_upgrade_at, prior_baseline, qualifying_candidate_found, upgrade_rule, upgrades[], qualifying_case, qualifying_candidate, note, last_v5_run_utc

## 3) Counts only
- Cases checked: Track A 1640+, Track B 131, Track C 11, current v5 cycle 23, link-discovery 50+
- Thrown out / deleted: all non-qualifying cases in this hunt — no confirmed sub-threshold case folders kept
- Candidates: 3 qualifying not-yet-charged candidates
- Already charged: 7 total — 1 case held in the 4 MILLION- folders, plus 6 more with no case folders, listed in payout_hunter3.py and exclusions.json. All skipped as whistleblower opportunities
- PAY- / RANK- folders: 14 + 5 unverified leads, not confirmed cases. Every PAY- and RANK- evidence.json has an empty loss field — no amount was ever verified for any of them, so none was confirmed sub-threshold. PAY- folders are payout_hunter2 leads; RANK- folders are ranked leads. Kept as leads until verified or deleted on Cody's yes

## 4) Proudest hunts (no amounts/names here)
- Hunt 1: First million-plus candidate found via the upgraded v4 hunter, after 50+ random phishing targets produced no verifiable amount. Proved the upgrade rule works — SEC/CFTC enforcement first, crypto total_received before domain checks.
- Hunt 2: Link-discovery hunt that found 8 undiscovered wallets tied to the same operation, each over threshold on stablecoins alone, none in any public tracker. Found unpublished links, not re-reported public ones.
- Hunt 3: v5.2 tool build — link_graph, domain_fingerprint, sec_cftc_check fixes, amount_verify, payout_hunter5 — with tests that reproduced known candidates exactly and fixed two real bugs (bot-challenge read as clean, and a false-positive charged verdict). Tools now fail safe instead of faking a clean result.

## 5) What is missing
- A single no-rate-limit on-chain API with full pagination and prices — current APIs 429/timeout on deep pagination.
- A single reliable SEC/CFTC charged/not-charged search — currently DDG/Bing/Google News separately, with bot-challenges.
- TRON verification — Tronscan/Trongrid 429, Blockchair IP-blocked, many TRON addresses unscreened.
- Direct a-Shell access — Apple blocks it, so Shell must report out via GitHub, 1-minute watcher floor.

Full detail, with amounts and wallets, is in chat with Cody only, not in this public repo. — Nyx, 2026-12-06
