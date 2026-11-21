# Software Vulnerability Assessment and Defense: Security Analysis and Mitigation of the Digital Library Application

**Course:** CECY481 – Software Security
**Institution:** University of Jeddah, College of Computer Science & Engineering

| Group Members | Student ID | Contribution |
|---|---|---|
| عادل عوض المقاطي (Adel Almquti) | 2440382 | Understand the application & Recommend defenses and verify |
| محمد الحسن الفرج | 2440288 | Apply security analysis tools & Analyze vulnerabilities and threats |

**Instructor:** Dr.Muhammad Kamran Mahboob
**Submission Date:** 2026/11/27

---

## Abstract

This report assesses the **Digital Library**, a Node.js/Express/SQLite application with two parallel implementations supplied in the project repository: an intentionally **vulnerable** version and a **modified**, security-improved version. Using Semgrep (automated SAST), manual source-code review, and dynamic testing against both applications running locally, this assessment reproduced and retested the project's four documented vulnerabilities , login SQL injection (V1), search SQL injection (V2), DOM-based XSS (V3), and cookie/session forgery (V4) , and confirmed all four are fixed in the modified version by direct, live retesting.

Going further than the original documentation, this assessment also confirmed two authorization gaps left unfixed in the modified version (an unauthenticated reservation-update endpoint and a missing ownership check that lets any user cancel any other user's reservation), a new stored-XSS vector in the book `image_url` field, and tested , and rejected as a false positive , a hypothesized bug in the administrator-check middleware. All testing was performed locally against disposable test accounts; no public system was targeted. Full request/response evidence, raw Semgrep output, and source-code notes are provided in the accompanying `Evidence-Package/`.

## 1. Introduction

Secure handling of authentication, user data, and administrative functions is core to professional software practice. This assessment applies the CECY481 methodology to the Digital Library: a small library-management application supplied with both a vulnerable and a security-improved implementation. The goal is to understand its attack surface, apply complementary analysis techniques, investigate suspected weaknesses with root-cause and impact analysis, and verify defenses by retesting. Scope is limited to the supplied source code, tested only locally and with authorization.

## 2. Application Overview and Attack Surface

The Digital Library lets a visitor browse and search books without logging in, a **registered user** reserve books and view their own reservations, and an **administrator** manage books and reservation records.

![Login form and administrator panel](./photo/Figure%202.png)

*Figure 1. The login form, public search bar, and the administrator's "Manage Books" panel.*

The backend is a single Express application (`server.js`) over SQLite (`web.db`, via `better-sqlite3`), with three tables , `users`, `books`, `reservations` , identical in both implementations. Locked dependency versions (from each directory's own `package-lock.json`, not the version ranges in `package.json`): `express` 5.1.0, `better-sqlite3` 12.4.6, `bcrypt` 6.0.0, `jsonwebtoken` 9.0.2, `cookie-parser` 1.4.7, `sanitize-html` 2.17.0 , identical across both versions.

**Entry points and trust boundaries:** `/login`, `/register`, and `/search_book` take unauthenticated, attacker-controlled input directly into SQL text in the vulnerable version (V1, V2). The `webisTheBest` cookie is a second client-controlled trust boundary: trusted outright in the vulnerable version (V4). Authentication (`logIN`) and administrator authorization (`IamAdmin`) are separate middleware functions; as Section 5 shows, two reservation-related routes are missing one or both checks in **both** versions.

![Attack Surface Diagram of the Digital Library Application](./photo/Figure%203.png)

*Figure 2. Attack surface diagram, with findings A1 (login SQLi), A2 (search SQLi), A3 (cookie forgery), A4 (DOM XSS), and A5 (missing access control on `/update_reservations:id`) annotated. A second, equally serious missing-authorization gap on `GET /delete_reservations:id` , found by enumerating every route in `server.js` rather than relying on the routes named in the project's own documentation , is not marked on this diagram and is analyzed separately in Section 5.*

## 3. Security Assessment Methodology

Two complementary techniques were used, satisfying the "at least two, including one automated" requirement:

**Semgrep (SAST).** The project's own evidence (`p/javascript` registry pack via Semgrep CLI) is cited directly where available. Because this assessment's own environment has no network access to the Semgrep Registry, an independent scan was additionally run using Semgrep 1.186.0 against an offline, commit-pinned clone of the official open-source rule repository. Full raw JSON output, exact commands, and a result summary are in `Evidence-Package/semgrep/`.

![Project's own Semgrep scan of the vulnerable application](./photo/Figure%204.png)

*Figure 3. The project team's own Semgrep run against the vulnerable `server.js`: 5 findings, including two `cookies-secure-missing-express`/`session-fixation` alerts on the `webisTheBest` cookie , corroborating V4.*

This assessment's own offline scan additionally flagged `tainted-sql-string` directly at the vulnerable login (`server.js:193`) and search (`server.js:349`) queries , and confirmed both alerts **disappear** after the fix, independently corroborating the retest in Section 4.

**Manual source-code review.** Both `server.js` files (545/547 lines) and all `views/*.html` files were read in full and diffed line-by-line, rather than relying only on the excerpts in the project's own documentation; this is what surfaced the two additional authorization gaps in Section 5.

**Dynamic testing.** Both applications were run locally (`npm ci`, `node server.js`, `localhost:3000`), seeded with disposable test accounts, and every finding below was retested against the **running** application, not inferred from source alone. Full request/response transcripts are in `Evidence-Package/dynamic-testing/`.

These three techniques complement each other: Semgrep flags patterns fast but, as Section 5 shows, missed both authorization gaps entirely (no rule covers missing-middleware patterns); manual review found what Semgrep could not; dynamic retesting is what actually proves a fix works, rather than merely that the code changed.

## 4. Security Analysis Results and Vulnerability Findings

### V1 , Login SQL Injection → Authentication Bypass

**Affected file:** `The APPS/web vulnerability/server.js:193`
```js
db.prepare(`SELECT * FROM users WHERE username = '${req.body.username}' AND password_hash = '${req.body.password}' `).get()
```
**Root cause:** both fields are spliced into SQL text unparameterized; bcrypt comparison is present in the file but commented out, and passwords are stored in plaintext (a separate, related finding , CWE-256).

**Exploitation (retested live):** `password: "x' OR 1=1 -- "` with `username: "admin"` returns `HTTP 200` and an admin session cookie , full authentication bypass with no valid password. Full transcript: `Evidence-Package/dynamic-testing/V1-login-sqli.md`.

**Impact / CWE-89, CWE-287:** unauthenticated full account takeover, including admin. **Severity: Critical.**

**Modified version (`server.js:191,199`):** parameterized `WHERE username = ?` plus `bcrypt.compareSync`. **Retested** with the identical payload → `HTTP 400`; real password still authenticates normally with a proper JWT cookie. **Status: Fix Implemented and Verified.**

### V2 , Search SQL Injection → Unauthorized Data Extraction

**Affected file:** `The APPS/web vulnerability/server.js:349`
```js
db.prepare(`SELECT * FROM books WHERE title LIKE '%${req.params.query}%'`).all()
```

![Vulnerable search route source code](./photo/Figure%206.png)

*Figure 4. The vulnerable, unparameterized `/search_book/:query` handler.*

**Exploitation (retested live):** the UNION payload `A' AND 1=0 UNION SELECT NULL AS A, NULL AS c, NULL AS f, * FROM reservations --`, sent with **no authentication**, returned a row from the `reservations` table including its confidential `admin_notes` field. Full transcript: `Evidence-Package/dynamic-testing/V2-search-sqli.md`.

**Impact / CWE-89:** unauthenticated cross-table data extraction. **Severity: Critical.**

**Modified version (`server.js:353`):** parameterized `LIKE ?`. Note: the query is also passed through `sanitize-html`, but that strips HTML tags, not SQL metacharacters , the parameterized query, not the sanitizer, is what stops this attack. **Retested** with the identical UNION payload → empty result set (also matching the project's own retest screenshots). **Status: Fix Implemented and Verified.**

### V3 , Cross-Site Scripting (DOM-based, not Reflected)

**Affected file:** `The APPS/web vulnerability/views/books.html:124-131` , the search query is inserted into `element.innerHTML` entirely client-side, after a `fetch()` round-trip. Because the injection happens in the browser's own DOM rather than in server-rendered HTML, this is more accurately **DOM-based XSS**, not the "Reflected XSS" label in the project's own documentation.

![XSS alert execution in a real browser](./photo/Figure%208.png)

*Figure 5. The documented payload (`...<img src="x" onerror="alert('Adel almquti')">`) executing as a real browser `alert()`, confirming genuine script execution, not merely text reflection.*

A headless-DOM (jsdom) reproduction of the exact sink independently confirms the payload parses into a live `<img>` element with a working `onerror` attribute (transcript: `Evidence-Package/dynamic-testing/V3-dom-xss.md`).

**Impact / CWE-79:** arbitrary JS execution in the victim's session. **Severity: High.**

**Modified version:** the vulnerable `zz()` function is removed, but two other `innerHTML` sinks remain (`books.html:160,200`), rendering database fields sanitized only against HTML **tags** at write time (`sanitize-html`, tags stripped). This is incomplete for attribute-context injection , see the new finding in Section 5. **Status: Fix Implemented for this specific sink; residual risk elsewhere (Section 5).**

### V4 , Cookie Manipulation and Session Integrity

**Affected file:** `The APPS/web vulnerability/server.js:97` , `req.user = req.cookies.webisTheBest` with JWT verification commented out.

**Exploitation (retested live):** logged in as a non-admin test account, then hand-built a cookie `{"userid":1,"username":"admin"}` with no signature at all → granted `{"IS":true}` and full `GET /admin` access. Full transcript: `Evidence-Package/dynamic-testing/V4-cookie-manipulation.md`.

**Impact / CWE-565, CWE-287:** trivial privilege escalation to administrator. **Severity: Critical.**

**Modified version (`server.js:97,207-210`):** `jwt.verify()`/`jwt.sign()`, plus `httpOnly`, `secure`, `sameSite: "strict"` on the cookie.

![Cookie before/after comparison](./photo/Figure%2017.png)

*Figure 6. Before (vulnerable): a readable JSON cookie, `Secure` unchecked. After (modified): a signed JWT, `Secure` now checked.*

**Retested** with the identical forged, unsigned cookie → `{"IS":false}` and `302 Found → /` on `/admin`. Note: `sameSite: "strict"` reduces but does not replace dedicated CSRF protection , both Semgrep scans independently confirm no CSRF middleware exists in either version. **Status: Fix Implemented and Verified.**

## 5. Additional Findings and Residual Risks

**Missing authorization on `POST /update_reservations:id`** (both versions, unchanged, `server.js:449`/`452`): no `logIN` or `IamAdmin` middleware. Retested live: a request with **no cookie at all** successfully changed a reservation's `status` and `admin_notes`. CWE-862. **Severity: High. Confirmed , Not Fixed.** (`Evidence-Package/dynamic-testing/update-reservations-missing-auth.md`)

**Missing ownership check (IDOR) on `GET /delete_reservations:id`** (both versions, unchanged) , found only by enumerating every route rather than trusting the documented route list: `logIN` is required, but nothing checks that the caller owns the reservation. Retested live: an unrelated second test account, owning no reservations itself, successfully cancelled another user's reservation. It is also a state-changing `GET` route, triggerable via a plain link or `<img>` tag. CWE-862/CWE-639. **Severity: High. Confirmed , Not Fixed.** (`Evidence-Package/dynamic-testing/delete-reservations-idor.md`)

**Attribute-breakout stored XSS via `image_url`** (modified version, new finding): `sanitize-html`'s tag-stripping does not escape a bare quote character, so a value like `x" onerror="alert(1)` passes through unchanged and breaks out of `<img src="...">` when rendered. Reproduced end-to-end: stored via the admin-only `/create_book`, confirmed unmodified in the database, then confirmed to render as a live `onerror` attribute using the actual template code. Requires an admin session to plant, but affects every visitor of the public catalog once planted. CWE-79. **Severity: Medium–High. Confirmed , Not Fixed.** (`Evidence-Package/dynamic-testing/image-url-attribute-xss.md`)

**`IamAdmin` logic , investigated, not confirmed.** The assignment brief's own hypothesis (`!is_admin == 1` always evaluating false) does not match the actual code in **either** version, which correctly checks `is_admin.is_admin == 0`. Verified live with both a non-admin account (denied) and the real admin account (granted). **False Positive**, reported rather than silently dropped. (`Evidence-Package/source-review-notes.md`)

**JWT secret in Git history.** `The APPS/web/.env` has been tracked in the project's Git history since its first commit; `.gitignore` does not exclude it. Whether the GitHub repository is public could not be confirmed from this environment (an unauthenticated API check returned `403`, which is inconclusive). The secret's value itself was never printed or stored anywhere in this assessment. **Residual Risk , rotate the secret regardless; visibility unconfirmed.** (`Evidence-Package/source-review-notes.md`)

## 6. Defenses and Verification

| Finding | Defense | Implementation Status | Verification Result |
|---|---|---|---|
| V1 , Login SQLi | Parameterized SQL + `bcrypt.compareSync` | Present in modified source | **Fix Implemented and Verified** (live retest) |
| Plaintext passwords | `bcrypt.hashSync` at registration | Present in modified source | Fix Implemented |
| V2 , Search SQLi | Parameterized SQL | Present in modified source | **Fix Implemented and Verified** (live retest) |
| V3 , DOM XSS (search echo) | Vulnerable sink removed | Present in modified source | Fix Implemented (this sink only) |
| V4 , Cookie manipulation | `jwt.sign()`/`jwt.verify()` + secure cookie flags | Present in modified source | **Fix Implemented and Verified** (live retest) |
| `/update_reservations:id` auth | Add `logIN, IamAdmin` | **Absent** in modified source | **Not Fixed** (live retest confirms exploitable) |
| `/delete_reservations:id` ownership | Add ownership/admin check; move off `GET` | **Absent** in modified source | **Not Fixed** (live retest confirms exploitable) |
| `image_url` attribute XSS | Attribute-context encoding / `setAttribute` | **Absent** in modified source | **Confirmed , Not Fixed** (live retest) |
| CSRF protection | Explicit CSRF token | **Absent** in both versions | **Residual Risk** (Semgrep, both scans) |

At least two fixes were implemented **and** retested with live, reproducible evidence rather than inferred from source alone: **V1** and **V2** (SQL injection, both with before/after payload replay), with **V4** also independently retested the same way.

## 7. Conclusion

All four originally documented vulnerabilities are confirmed real in the vulnerable implementation and confirmed fixed in the modified implementation, each by direct retest rather than by trusting the project's own write-up. The modified version is **not** fully secure, however: two distinct authorization gaps (on `/update_reservations:id` and `/delete_reservations:id`) and a new attribute-breakout XSS vector remain, all confirmed by live exploitation. One assumption carried over from the assignment brief , the `IamAdmin` logic bug , was tested directly and found not to hold, which is reported plainly rather than assumed true. Priority next steps: add authorization middleware to both reservation routes identified in Section 5, fix the `image_url` encoding gap, add CSRF protection, and rotate the JWT secret.

## References

1. MITRE, "CWE-89: SQL Injection." https://cwe.mitre.org/data/definitions/89.html
2. MITRE, "CWE-79: Cross-site Scripting." https://cwe.mitre.org/data/definitions/79.html
3. MITRE, "CWE-565: Reliance on Cookies without Validation and Integrity Checking." https://cwe.mitre.org/data/definitions/565.html
4. MITRE, "CWE-862: Missing Authorization." https://cwe.mitre.org/data/definitions/862.html
5. MITRE, "CWE-639: Authorization Bypass Through User-Controlled Key." https://cwe.mitre.org/data/definitions/639.html
6. OWASP, "SQL Injection Prevention Cheat Sheet." https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
7. OWASP, "DOM based XSS Prevention Cheat Sheet." https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html
8. OWASP, "Web Security Testing Guide." https://owasp.org/www-project-web-security-testing-guide/
9. Semgrep, Inc., "Semgrep Documentation." https://semgrep.dev/docs/
10. OpenJS Foundation, "Express.js , Production Best Practices: Security." https://expressjs.com/en/advanced/best-practice-security.html
11. M. Jones, J. Bradley, N. Sakimura, "JSON Web Token (JWT)," IETF RFC 7519, 2015. https://www.rfc-editor.org/rfc/rfc7519

## Team Contributions

| Member | Contribution |
|---|---|
| عادل عوض المقاطي (Adel Almquti)  | Understand the application & Recommend defenses and verify |
|(Mohamed Al-Hassan)  محمد الحسن الفرج |  Apply security analysis tools & Analyze vulnerabilities and threats |

*Full supporting evidence , raw Semgrep JSON output, complete request/response transcripts for every finding, and source-review notes , is in `Evidence-Package/`. All 20 original project images remain unmodified in `analysis/photo/`; see `Evidence-Package/README.md` for which were used here and why.*

For more information, check out my [GitHub profile](https://github.com/adel511CY/Digital-Library/tree/main).

