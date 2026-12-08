# Handoff
_Updated by the last agent session. Keep under 40 lines._

## Current state
- Branch `feature/semantic-lifting-gcp`. Backend + frontend work end to end on Windows and Kali without an API key.
- Backend: `pytest` green (96 tests, pinned stack, Python 3.11). Frontend: `npm test` (11), `typecheck`, `lint`, `build` green.
- Kali/Linux: `./run.sh` sets everything up and starts API `:8080` + UI `:5173`. Python env is `~/.venvs/origintrace-core` (the repo `.venv` is the Windows one; the drive is shared).
- CI: `.github/workflows/ci.yml` runs both suites on pull requests and pushes to `main`. PR #1 tracks this branch.
- Pipeline modes: `llm` (Gemini, falls back to heuristics), `heuristic` (offline rules), `mock` (`USE_MOCK=true`). See README "Running Locally".
- One API contract: `models.py` `FinalReport` <-> `frontend/src/types/report.ts`. Change both together.

## What changed last session (2026-12-08, first run on Kali with radare2 6.0.5)
- radare2 path was never exercised before and returned no functions: no r2ghidra plugin means `pdgj` is empty. `extractors/r2util.decompile` now falls back to `pdc`; `/health` reports `r2ghidra` separately.
- Import cross-references used flag names that do not exist in r2 6 (`sym.imp.<name>`); now `axtj @ <plt address>` after `aaa`. r2 runs with `-2` (quiet) and `anal.timeout=30`.
- Binary indicators always come from the pure-Python scan (`scan_file_for_iocs`), so results match with and without r2. r2's `izj` escaped control characters and produced fake paths.
- `ioc.py`: dotted quads that are OIDs or versions (`2.5.29.17`, `6.0.0.0`) and junk drive paths (`W:\S`) are no longer indicators. `is_ioc` removed (unused).
- PE imports by ordinal are named via `pefile.ordlookup` (netcat's WSOCK32 imports were invisible).
- Concolic results keep only strings absent from the file on disk (static strings were reported as "decrypted").
- Scripts: rules only see the first 3000 chars of source, so reverse shells behind a licence header scored 0. `SUSPICIOUS_GENERIC` in `script_extractor.py` scans the whole file in every language (sockets, shell, PHP/JSP web-shell calls). A URL path is no longer an "encoded blob".
- Rules: new T1505.003 Web Shell; T1095 covers WSOCK32, `fsockopen`, Perl sockets, .NET `Net.Sockets`; `requests.` alone no longer counts as a network API.
- ELF: decompiles `main` when r2 finds it (was `entry0`, libc start-up only).
- Frontend: `npm test` loads `.ts` through `tests/register-ts.mjs` (distro Node builds lack type stripping). `run.sh` adds Linux `rolldown`/`lightningcss` bindings beside the Windows ones in the shared `node_modules`.

## Next steps
- Deploy and smoke-test on Cloud Run (Dockerfile model pre-download and `cloudbuild.yaml` `^@^` delimiter still unbuilt). Verify the r2ghidra path there; only `pdc` was run here.
- Gemini agents are tested with a fake client only; run one real `llm` analysis with a key.
- Detection gaps seen on real samples: mimikatz scores High from imports only (no LSASS/credential rule; binary keyword strings are not collected). UPX-packed PEs score Low (25).
- Package ideas not done: registry delta, one level of nested archives, `setup.py` `cmdclass`.

## Open questions / gotchas
- A `npm install` on Windows removes the Linux bindings from `frontend/node_modules`; rerun `./run.sh setup` on Kali (and `npm ci` on Windows if the reverse happens).
- Benign scripts that mention a URL next to `urllib`/`requests.get(` still get T1071.001 at Low (10).
- `extractors/pe_extractor.py` and `mock_dropper.py` are unused legacy files; delete or keep?
- `.venv` on the Windows box is a uv-managed Python 3.12 with unpinned packages; the pinned stack is the source of truth.
- `graphify-out/GRAPH_REPORT.md` + `graph.json` are committed; rebuild with `/graphify . --update` after large changes.
