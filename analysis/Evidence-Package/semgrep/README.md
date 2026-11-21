# Semgrep Evidence

## Tool and configuration

- **Semgrep version:** 1.186.0
- **Ruleset:** offline clone of the official open-source rule repository `github.com/semgrep/semgrep-rules`, pinned to commit `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` (2026-11-10), using the `javascript/` rule tree (177 rules after directory resolution).
- **Why not the registry `p/javascript` pack:** this assessment's sandboxed environment has no outbound network access to `semgrep.dev`. The project team's own registry-based scans (captured in the main report's Figures 4 and 20) used `semgrep scan --config p/javascript` / `semgrep --config-auto` against the Semgrep Registry directly and are cited there as-is; they are a different, non-identical ruleset from the one used here, so finding counts are not directly comparable between the two sources.
- **Commands run:**
  ```bash
  semgrep scan --config <offline semgrep-rules clone>/javascript "The APPS/web vulnerability" --json -o before-fix-scan.json --metrics=off
  semgrep scan --config <offline semgrep-rules clone>/javascript "The APPS/web"                --json -o after-fix-scan.json  --metrics=off
  ```

## Files

- `before-fix-scan.json` — full raw Semgrep JSON output against `The APPS/web vulnerability/` (15 files scanned).
- `after-fix-scan.json` — full raw Semgrep JSON output against `The APPS/web/` (16 files scanned).

## Summary of results

**Before (vulnerable):** 5 findings —
- `express.security.injection.tainted-sql-string` at `server.js:193` (V1 login query)
- `express.security.injection.tainted-sql-string` at `server.js:349` (V2 search query)
- `express.security.audit.express-check-csurf-middleware-usage` at `server.js:11` (INFO)
- `lang.correctness.missing-template-string-indicator` ×2 at `public/js/config.js:28-36` (INFO, not security-relevant)

**After (modified):** 4 findings —
- `express.security.audit.express-check-csurf-middleware-usage` at `server.js:11` (INFO, unchanged)
- `lang.security.audit.detect-redos` at `server.js:237` (WARNING) — investigated and empirically not reproduced as an actual slowdown in Node's V8 engine up to 40 repetitions of the ambiguous group (see main report, Section 3). Reported as a suspected-but-not-confirmed finding.
- `lang.correctness.missing-template-string-indicator` ×2 at `public/js/config.js:28-36` (INFO, unchanged)

The two `tainted-sql-string` findings present in the before-scan are **absent** from the after-scan — independent, tool-based corroboration that both SQL injection points were parameterized in the modified version, consistent with the live dynamic retest in the main report.

## Limitations

- No rule in this offline ruleset flagged the DOM-based XSS sink in `books.html` (an `.html` file with inline `<script>`, which Semgrep's default JS file matching does not scan) or the missing-authorization issues on `/update_reservations:id` / `/delete_reservations:id`. These were confirmed instead by manual review and live dynamic testing (see `../dynamic-testing/`). This is a genuine tool limitation, not evidence that those issues are safe.
