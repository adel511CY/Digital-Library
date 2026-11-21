# Evidence Package — Digital Library Security Assessment

This folder holds the detailed, reproducible evidence that supports the main report (`../Digital-Library-Security-Assessment-Report.md`), kept separate so the main report can stay within the required 8–12 pages. Nothing here duplicates or moves the 20 original project images, which remain exactly where they were, in `analysis/photo/`.

## Contents

| Path | Contents |
|---|---|
| `semgrep/before-fix-scan.json` | Full raw Semgrep JSON output against `The APPS/web vulnerability/` |
| `semgrep/after-fix-scan.json` | Full raw Semgrep JSON output against `The APPS/web/` |
| `semgrep/README.md` | Tool version, ruleset source/commit, commands run, and a plain-language summary of both scans |
| `dynamic-testing/V1-login-sqli.md` | Full request/response evidence for the login SQL-injection bypass and its fix |
| `dynamic-testing/V2-search-sqli.md` | Full request/response evidence for the search SQL-injection / UNION data leak and its fix |
| `dynamic-testing/V3-dom-xss.md` | Source-to-sink trace and headless-DOM reproduction of the XSS sink |
| `dynamic-testing/V4-cookie-manipulation.md` | Full request/response evidence for the cookie-forgery privilege escalation and its fix |
| `dynamic-testing/update-reservations-missing-auth.md` | Evidence for the missing-authorization finding on `POST /update_reservations:id` |
| `dynamic-testing/delete-reservations-idor.md` | Evidence for the missing-ownership-check (IDOR) finding on `GET /delete_reservations:id` |
| `dynamic-testing/image-url-attribute-xss.md` | Full reproduction of the attribute-breakout stored XSS in the `image_url` book field |
| `source-review-notes.md` | The `IamAdmin` logic investigation (found **not** to be a real bug) and the `.env` / Git-history check for the JWT secret |

## Screenshots used in the main report (6 of 19)

`Figure 2.png`, `Figure 4.png`, `Figure 6.png`, `Figure 8.png`, `Figure 17.png` (all in `analysis/photo/`), plus `analysis/attack-surface-diagram.jpg` (a diagram produced separately for this assessment, not one of the original 19).

## Remaining original screenshots (supplementary — not altered, moved, or renamed)

All still in `analysis/photo/`, unused in the main report but available as supplementary evidence:

- `Figure 1.png` — homepage (redundant with Figure 2's broader view)
- `Figure 3.png`, `Figure 5.png` — duplicate captures of the same baseline login-rejection test
- `Figure 7.png` — raw `/get_all_book` JSON dump (general data-shape reference)
- `Figure 9.png` — decoded unsigned cookie in Burp (corroborates V4; Figure 17 was chosen instead as a clearer single before/after image)
- `Figure 10.png`, `Figure 11.png`, `Figure 13.png` — source-code screenshots of the modified login/search/cookie-handling code (the same code is already quoted directly as text in the main report, which is more precise than an editor screenshot for citation purposes)
- `Figure 14.png`, `Figure 15.png` — the project's own retest pair for V1/V2 against the modified application (summarized in `dynamic-testing/V1-login-sqli.md` and `V2-search-sqli.md`)
- `Figure 16.png` — the XSS payload typed into the search box (pre-execution state; Figure 8 shows the actual execution and was prioritized)
- `Figure 18.png`, `Figure 19.png` — further V4/auth retest screenshots (invalid-JWT and no-cookie requests correctly redirected)
- `Figure 20.png` — the project's own after-fix Semgrep scan (summarized in `semgrep/README.md`; Figure 4's before-scan was prioritized in the main report to keep to one Semgrep image there)

No screenshot in this project contains a visible password, JWT signing secret, or other value requiring redaction; the cookie/token values shown in the figures above belong to disposable local test accounts, not production credentials.

## Missing Evidence

- Confirmation of the GitHub repository's actual public/private visibility setting (see `source-review-notes.md`) — not obtainable from this environment; must be checked directly in the repository's settings.
- A registry-based (`p/javascript`) Semgrep scan equivalent to the project's own Figures 4/20, run from this environment — not possible due to no outbound network access to `semgrep.dev` here; an offline, commit-pinned equivalent ruleset was used instead and is clearly labeled as such throughout.
