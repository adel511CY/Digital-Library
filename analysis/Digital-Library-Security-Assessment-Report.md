# Software Vulnerability Assessment and Defense: Security Analysis and Mitigation of the Digital Library Application

**Course:** CECY481 – Software Security  
**Institution:** University of Jeddah, College of Computer Science & Engineering  
**Instructor:** Dr. Muhammad Kamran Mahboob  
**Submission date:** 2026/11/27  
**Project repository:** [https://github.com/adel511CY/Digital-Library](https://github.com/adel511CY/Digital-Library) 

## Group Members

| Group Members | Student ID | Contribution |
|---|---|---|
| عادل عوض المقاطي (Adel Almquti) | 2440382 | Understand the application & Recommend defenses and verify |
|(Mohamed Al-Hassan)  محمد الحسن الفرج | 2440288 | Apply security analysis tools & Analyze vulnerabilities and threats |

## Abstract

This report assesses the Digital Library, a Node.js/Express/SQLite application that exists in two versions in our repository: an intentionally vulnerable version and a modified version with security fixes. We used three techniques on locally hosted copies: Semgrep (automated static analysis), manual code review, and dynamic testing with Burp Suite. We confirmed the four vulnerabilities documented in our earlier project README: login SQL injection (V1), search SQL injection (V2), DOM-based XSS (V3) and cookie forgery (V4). Replaying the original payloads against the modified version shows that the fixes for V1, V2 and V4 work. For V3 the vulnerable function was removed, but we verified this by source review only; we did not repeat the browser test, and other `innerHTML` sinks remain. We also found three weaknesses that the modified version still contains: an unauthenticated reservation-update route (V5), a missing ownership check on reservation cancellation (V6) and an attribute-breakout stored XSS (V7). We tested and rejected one suspected flaw in the administrator check. All testing was local, against disposable test accounts.

## 1. Introduction and Scope

Handling authentication, user data and administrative functions securely is core to professional software practice. This assessment follows the CECY481 handout: understand the attack surface, apply complementary analysis tools, investigate suspected weaknesses with root cause and impact, recommend defenses, and verify fixes by retesting.

**Background of the application.** The Digital Library was written by a member of our team as an earlier project. Its README (January 2026) documents four vulnerabilities and labels the XSS issue as reflected. In this project we re-analysed both versions with Semgrep, Burp Suite and a full line-by-line review. This corrected the XSS classification, added tool-based evidence and retests, and found three further weaknesses (V5–V7) that the README does not mention. 

**Scope.** We assessed the GitHub archive of `adel511CY/Digital-Library` (a public repository) at commit `e9d31fd`, folders `The APPS/web vulnerability/` (vulnerable) and `The APPS/web/` (modified). The code, the screenshots and the evidence package are in the public repository, [https://github.com/adel511CY/Digital-Library](https://github.com/adel511CY/Digital-Library). Tests ran only locally against disposable accounts. No third-party system was scanned or attacked.

## 2. Application Overview and Attack Surface

The Digital Library lets a visitor browse and search books without logging in, a registered user reserve books and view their own reservations, and an administrator manage books and reservation records. It is a single Express application (`server.js`) over SQLite (`web.db`, via `better-sqlite3`) that serves static HTML pages with inline JavaScript. The database has three tables (`users`, `books`, `reservations`), identical in both versions. Locked dependency versions (from `package-lock.json`, identical in both versions): express 5.1.0, better-sqlite3 12.4.6, bcrypt 6.0.0, jsonwebtoken 9.0.2, cookie-parser 1.4.7, sanitize-html 2.17.0.

**Entry points.** Public: `POST /login`, `POST /register`, `GET /search_book/:query`, `GET /get_all_book`, `GET /getbookbyID:id`. Logged-in users: `GET /my-reservations`, `POST /create_reservations`, `GET /getmyreservations`, `GET /delete_reservations:id`. Administrator: `GET /admin`, `POST /create_book`, `POST /update_book:id`, `POST /update_value:id`, `POST /delete_book:id`, `GET /get_all_reservations`. One sensitive route, `POST /update_reservations:id`, has no middleware at all.

**Sensitive operations.** Credential checking and session issuing (`/login`, `/register`), reading the reservations table (including the confidential `admin_notes` field), changing or cancelling reservations, and managing books.

**Trust boundaries.** TB1: browser to server. Everything a client sends is untrusted: body fields, the URL path, and the `webisTheBest` session cookie. TB2: visitor, user and administrator, enforced by the `logIN` and `IamAdmin` middleware. TB3: application to SQLite. `/login` and `/search_book` build SQL by string concatenation in the vulnerable version (V1, V2); `/register` uses parameterized queries in both versions.

<img src="./photo/Figure%203.png" alt="Attack surface diagram" width="100%">

*Figure 1. Attack surface diagram. The labels in the diagram map to the finding IDs used in this report: A1 = V1 (login SQLi), A2 = V2 (search SQLi), A3 = V4 (cookie forgery), A4 = V3 (DOM XSS), A5 = V5 (missing access control on `/update_reservations:id`). The ownership gap on `GET /delete_reservations:id` (V6) is not marked on the diagram.*

## 3. Security Assessment Methodology

### 3.1 Techniques and why we chose them

We used three complementary techniques, one of them automated.

- **Semgrep (SAST), automated.** It is open source, has JavaScript/Express rules (including taint-style SQL injection and cookie rules), and runs offline on source code, so it gives a fast first pass over both versions [14].
- **Manual code review.** Pattern rules cannot see missing checks or business logic. We read both `server.js` files (545 and 547 lines) and all `views/*.html` files in full and diffed the two versions line by line.
- **Dynamic testing with Burp Suite.** An alert is not proof of exploitation. We replayed each payload against the running application with Burp Repeater and repeated the same request against the modified version to verify fixes [13].

### 3.2 Tools, versions and configuration

| Tool | Version | Configuration | Run by / environment |
|---|---|---|---|
| Semgrep CLI | 1.176.1 | Vulnerable: `semgrep scan --config p/javascript server.js` (309 rules, 1 file). Modified: `semgrep --config=auto .` in `The APPS/web` (387 rules, 16 files) | Team, Windows PowerShell (Figure 2) |
| Semgrep CLI | 1.186.0 | Same command on both folders, local copy of `semgrep-rules` pinned to commit `a5ad171` (`javascript/` tree, 177 rules), JSON output | Separate environment without access to the Semgrep registry |
| Burp Suite Community | v2026.11.2 | Repeater; same request replayed against both versions | Team (Figures 3–6) |
| Node.js scripts, curl, jsdom | n/a | Seeded disposable accounts (`admin`, `alice`, `bob`); transcripts in `Evidence-Package/dynamic-testing/` | Separate environment |

### 3.3 Semgrep results and interpretation

<img src="./photo/Figure%204.png" alt="Semgrep scan of the vulnerable server.js" width="88%">

<img src="./photo/Figure%2020.png" alt="Semgrep scan of the modified version and semgrep --version" width="72%">

*Figure 2. Our own Semgrep runs. (a) Vulnerable `server.js` with `p/javascript`: 5 findings. This capture was taken from an earlier revision of the file, so its line numbers differ slightly from the final source (cookie calls at lines 216 and 274 here, 216 and 272 in commit `e9d31fd`). (b) Modified version with `--config=auto .`: 4 findings; the terminal also shows `semgrep --version` = 1.176.1.*

| Scan | Vulnerable version | Modified version |
|---|---|---|
| Our scan, registry rules (Figure 2) | 5: `console-log-express` (1), `session-fixation` (2), `cookies-secure-missing` (2) | 4: `express-check-csurf-middleware-usage`, `session-fixation` (2), `django-no-csrf-token` on `login.html` |
| Pinned rules, Semgrep 1.186.0 (`Evidence-Package/semgrep/`) | 5: `tainted-sql-string` at `server.js:193` and `:349`, csurf audit (INFO), `missing-template-string-indicator` (2, INFO) | 4: csurf audit (INFO), `missing-template-string-indicator` (2, INFO), `detect-redos` at `server.js:237` |

We read the findings as follows.

- **SQL injection.** Our registry scan did not report either concatenated query, while the pinned rule set flagged both (`server.js:193`, `:349`) as `tainted-sql-string`. We did not investigate why; for this code the registry scan produced a false negative. Both alerts disappear in the modified version, which supports the dynamic retests in Section 4 but does not replace them.
- **Cookie alerts.** `cookies-secure-missing` is a transport-flag issue (CWE-614 [9]), not the missing-integrity flaw behind V4, so it is related evidence only. It disappears in the modified version, consistent with `secure: true`. The `session-fixation` alerts remain after the fix. They are pattern-based: in both versions the cookie value is built on the server from database fields, not copied from the request, so we treat them as false positives for session fixation. They do point at the cookie code where V4 lives.
- **False positives.** `django-no-csrf-token` fires on an Express app. `missing-template-string-indicator` (`public/js/config.js:28-36`) matches CSS inside a template literal. `console-log-express` flags `console.log(req.user)`, which writes session data to the log (low value).
- **Inconclusive.** `detect-redos` flags the email regex at `server.js:237`, which exists only in the modified version. In a short Node.js timing test, an input of 50,000 repeated `a.` groups followed by `!` took about 2.6 ms (one input shape only), so we found no slowdown and do not count it as a vulnerability (CWE-1333 [10]).
- **No CSRF middleware** is reported by the csurf audit rule. See residual risks in Section 5.

### 3.4 Limitations

Semgrep's default JavaScript matching does not scan inline `<script>` blocks in `.html` files, and none of the rule sets we ran has a rule for missing middleware. So Semgrep did not flag V3, V5, V6 or V7; a clean Semgrep result is therefore not evidence of safety. We did not repeat the XSS tests (V3 retest, V7) in a real browser on the modified version. Test data was seeded locally, so absolute counts have no meaning.

## 4. Vulnerability Analysis

**Severity method.** We ask two questions: what does the attacker need (no account, a normal account, an administrator account, or a victim who must act) and what do they gain (full account takeover, other users' data or actions, or limited effect). Critical means no credentials and full compromise; High means no credentials with an integrity impact, or any user acting on other users' data; Medium needs an administrator account or victim interaction; Low needs the victim to attack themselves.

### V1: Login SQL injection and authentication bypass (CWE-89, CWE-287, CWE-312)

**Location.** `The APPS/web vulnerability/server.js:193`:

```js
db.prepare(`SELECT * FROM users WHERE username = '${req.body.username}' AND password_hash = '${req.body.password}' `).get()
```

**Attacker input and conditions.** The `username` and `password` body fields; no account or prior access is needed.

**Root cause.** Both fields are concatenated into the SQL text [1], [11]. The bcrypt comparison exists but is commented out (lines 205–209), and passwords are stored in plaintext (registration insert, `seed.js`), a separate weakness (CWE-312 [4]).

**Exploitation (transcript only).** `username: admin`, `password: x' OR 1=1 -- ` returns HTTP 200 and a session cookie (`Evidence-Package/dynamic-testing/V1-login-sqli.md`). The query becomes `... username = 'admin' AND password_hash = 'x' OR 1=1 -- '`. `AND` binds tighter than `OR`, so the condition is true for every row and `.get()` returns the first row of `users`. This was the administrator only because that account has id 1.

**Impact and severity.** Anyone can log in as the first user, here the administrator, without a password (improper authentication, CWE-287 [3]). **Critical.**

**Defense and verification.** The modified version uses `WHERE username = ?` (`server.js:191-192`) and `bcrypt.compareSync` (`:199`), and hashes passwords at registration. We replayed the injection against the modified build (Figure 3): HTTP 400, "invalid password OR username". The transcript also shows that a correct password still logs in with a signed JWT cookie. **Fixed and retested.**

<img src="./photo/Figure%2014.png" alt="Burp: login injection rejected" width="85%">

*Figure 3. Burp Repeater against the modified version: `username=admin&password='OR 1=1 --` is rejected with 400.*

### V2: Search SQL injection and unauthorized data extraction (CWE-89)

**Location.** `server.js:349`, public route `GET /search_book/:query`:

```js
db.prepare(`SELECT * FROM books WHERE title LIKE '%${req.params.query}%'`).all()
```

**Attacker input and conditions.** The URL path segment; no authentication.

**Root cause.** The same unparameterized concatenation [1], [11]. The route returns every selected column as JSON, so injected UNION rows are echoed to the attacker.

**Exploitation.** The payload `A' AND 1=0 UNION SELECT NULL AS A, NULL AS c, NULL AS f, * FROM reservations --` returns reservation rows (Figure 4a). `books` has 10 columns and `reservations` 7, so three `NULL`s align the column count. Reservation values appear under book column names: `description` holds the reservation id, `isbn` the `user_id`, `quantity` the `book_id`, `available_quantity` the status and `updated_at` the confidential `admin_notes`. We demonstrated the `reservations` table. The `users` table is reachable the same way; we did not test it.

**Impact and severity.** Unauthenticated cross-table read, including internal admin notes. **Critical.**

**Defense and verification.** The modified version binds the value: `LIKE ?` with `%${query}%` passed as a parameter (`server.js:353-354`). The query also goes through `sanitize-html` (line 350), but that only strips HTML tags; the bound parameter is what stops the attack. The route was renamed to `/search_book:query` and the page updated (`books.html:107`), so `/search_book/<term>` now returns 404 and the retest must use the new form. Replaying the identical payload (Figure 4b) returns `{"success":true,"data":[]}`. A normal term (`GET /search_bookClean`) still returns the book. **Fixed and retested.**

<img src="../photo/the%204.png" alt="Burp: UNION response on the vulnerable version" width="100%">

<img src="./photo/Figure%2015.png" alt="Burp: UNION payload against the modified version" width="85%">

*Figure 4. (a) Vulnerable version (captured in January 2026 during the earlier project): the UNION payload returns reservation rows, with `admin_notes` in the `updated_at` field. (b) Modified version: the identical payload returns an empty `data` array.*

### V3: Cross-site scripting, DOM-based, not reflected (CWE-79)

**Location.** `web vulnerability/views/books.html`: `searchBooks()` reads `#searchInput` (line 96) and calls `zz(query)` (lines 124–139), which assigns an HTML template containing the term to `innerHTML` (line 125; the term is interpolated at line 128).

**Classification.** The README calls this reflected XSS. It is DOM-based: the server never renders the term. The server's JSON also echoes `query`, but the page does not use that field. The data flow is the search box value, then `innerHTML`, all in the browser [2], [12].

**Attacker input and conditions.** The only source is the text typed into the page's own search box. Nothing reads `location.search`, `location.hash` or stored data into this sink, so the victim must type or paste the payload. This is self-XSS and needs social engineering.

**Exploitation.** A search term containing an `<img src=x onerror=...>` element makes the browser run the handler (Figure 5; the broken image beside "your search is" is the injected element). The string typed in this run is not visible in the capture; the documented README payload is shown in `analysis/photo/Figure 16.png`. A jsdom reproduction in `V3-dom-xss.md` also shows the payload parsing into a live `<img>` with an `onerror` attribute.

**Impact and severity.** Script runs in the victim's session. The cookie is `HttpOnly`, so it cannot be read, but the script can call the application's endpoints as that user. Because the victim must trigger it themselves we rate it **Low**; it would rise to Medium or High if a delivery path existed (for example a term read from the URL).

**Defense and verification.** In the modified version `zz()` is removed, and the search term is used only in the `fetch` URL (`books.html:96-107`), never written to the DOM. This is **fixed by source review only; we did not repeat the browser test.** Other `innerHTML` sinks remain (`books.html:139`, `:179`); see V7. The general defense is `textContent` for text, DOM APIs or `setAttribute` for attributes, and a Content Security Policy.

<img src="./photo/Figure%208.png" alt="Browser alert from the injected element" width="62%">

*Figure 5. Vulnerable version, `localhost:3000/books`: the injected `<img onerror>` runs and shows `alert(1)`.*

### V4: Cookie manipulation and session forgery (CWE-565, CWE-287)

**Location.** `server.js:97-98`: `const decoded = /* jwt.verify( */ req.cookies.webisTheBest ...` then `req.user = decoded`, with verification commented out. The cookie is issued as a plain object (lines 214–220), without `Secure`.

**How it works.** Express serializes an object cookie value as JSON with a `j:` prefix, and `cookie-parser` turns it back into an object [16]. The server therefore trusts whatever object arrives. The `IamAdmin` middleware looks up `is_admin` by `req.user.userid`, so choosing `userid: 1` is enough.

**Attacker input and conditions.** The `Cookie` header; no login, only knowledge of the cookie format and a user id.

**Exploitation.** The issued cookie is readable JSON (Figure 6a, captured in January 2026). Sending a hand-edited cookie to `/IS_I_am_Good` returns `{"IS":true}` (Figure 6b); our transcript shows the same cookie opening `GET /admin`. The cookie in Figure 6b carries an expiry from August 2025 and a username that does not match its `userid`; the server checked neither.

**Impact and severity.** Anyone can become any user, including the administrator, without credentials. **Critical** [5].

**Defense and verification.** The modified version signs the cookie with `jwt.sign(..., process.env.JWTSSS)` (line 207), verifies it with `jwt.verify` (line 97), and sets `HttpOnly`, `Secure` and `SameSite=Strict` (lines 210–212) [15], [17]. A JWT gives integrity, not authorization; administrator status is still read from the database on every request, which is correct. A request with an invalid JWT cookie to `/admin` is redirected with 302 (Figure 6c), and our transcript shows the same forged cookie returning `{"IS":false}`. **Fixed and retested.** Note that browsers store a `Secure` cookie only over HTTPS or on `localhost`, so a demo over plain HTTP on a LAN address will not keep the session.

<img src="../photo/the%209.png" alt="Set-Cookie with a plain JSON cookie" width="52%">

<img src="./photo/Figure%209.png" alt="Burp: edited cookie accepted by the vulnerable version" width="68%">

<img src="./photo/Figure%2018.png" alt="Burp: invalid JWT rejected by the modified version" width="80%">

*Figure 6. (a) Vulnerable version: `Set-Cookie` carries URL-encoded JSON with `userid`, no signature, no `Secure`. (b) Vulnerable version: the edited `j:` cookie is accepted (`"IS":true`). (c) Modified version: `GET /admin` with an invalid JWT cookie returns 302 to `/`.*

### Additional findings still present in the modified version

**V5: Missing authorization on `POST /update_reservations:id` (CWE-862 [6]).** Lines 449 (vulnerable) and 452 (modified) have no `logIN` or `IamAdmin`. Transcript only: a request with no cookie changed a reservation's `status` and `admin_notes` (`update-reservations-missing-auth.md`). An anonymous user can alter any reservation. **High. Not fixed.** Defense: add `logIN, IamAdmin`, as the other admin routes have.

**V6: Missing ownership check on `GET /delete_reservations:id` (CWE-639 [7], CWE-862).** `logIN` is required but nothing checks that the caller owns the reservation (lines 536 and 539). Transcript only: a second account with no reservations cancelled another user's reservation (`delete-reservations-idor.md`). Registration is open and ids are sequential, so any visitor can do this; the route also changes state through GET. **High. Not fixed.** Defense: add `AND user_id = ?` (or an admin check) to the update, and use POST or DELETE.

**V7: Attribute-breakout stored XSS through `image_url` and `title` (CWE-79).** In the modified version `image_url` and `title` go through `sanitize-html` with no tags allowed (`server.js:306`, `:310`). That strips tags but leaves a bare `"`, so a value such as `x" onerror="alert(1)` is stored unchanged. The page then renders `<img src="${book.image_url}" alt="${book.title}">` (`books.html:142-143`, `:181`), where the quote closes the attribute. Evidence: the stored value was confirmed unchanged in the database, and a jsdom run of the template code shows a live `onerror` attribute (`image-url-attribute-xss.md`); we did not test it in a real browser. Only an administrator can plant the value (`/create_book`), but it then affects every visitor of the public catalog. **Medium. Not fixed.** Defense: create attributes with `setAttribute`, validate `image_url` as an http(s) URL, encode quotes, and add a CSP [12].

### Hypotheses tested and not confirmed

- **R1, `IamAdmin` logic.** We checked whether the middleware contains an operator-precedence flaw of the form `!is_admin == 1`, which would always be false. It does not: both versions use `if (is_admin.is_admin == 0)` (`server.js:140` modified, `:141` vulnerable). A non-admin account was denied and the real administrator was allowed. Rejected. As hardening, the check should deny by default (allow only when the value is 1), and reading the code shows that a validly signed token for a deleted user would make `is_admin` undefined and throw.
- **R2, ReDoS alert** at `server.js:237`: see Section 3.3. Inconclusive; not counted.

## 5. Assessment Table, Verification and Residual Risk

**Table 1. Vulnerability assessment table.**

| ID / CWE | Tool and validation evidence | Threat / impact / severity | Defense and verification |
|---|---|---|---|
| **V1** / CWE-89, CWE-287, CWE-312 | Semgrep `tainted-sql-string` (`:193`); manual review; transcript: `x' OR 1=1 -- ` gives 200 and a cookie | Login as the first user (admin) without a password. **Critical** | Parameterized query, `bcrypt.compareSync`, hashed passwords. Retest Fig. 3: payload gives 400. **Fixed and retested** |
| **V2** / CWE-89 | Semgrep `tainted-sql-string` (`:349`); Burp UNION response (Fig. 4a) | Unauthenticated read of `reservations` incl. admin notes. **Critical** | `LIKE ?` with bound value. Retest Fig. 4b: empty result. **Fixed and retested** |
| **V3** / CWE-79 (DOM) | Not flagged by Semgrep; manual review; browser `alert(1)` (Fig. 5) | Script in the victim's own session; victim must type the payload. **Low** | `zz()` removed, term never written to DOM. **Fixed (source review only)**; browser retest not done |
| **V4** / CWE-565, CWE-287 | Related Semgrep alerts only; Burp: edited cookie accepted (Fig. 6a–b) | Become any user, incl. admin, without credentials. **Critical** | `jwt.sign`/`jwt.verify`, `HttpOnly`, `Secure`, `SameSite=Strict`. Retest Fig. 6c and transcript: rejected. **Fixed and retested** |
| **V5** / CWE-862 | No Semgrep rule; manual route review; transcript: no cookie gives 200 and data changed | Anonymous change of any reservation. **High** | Add `logIN, IamAdmin`. **Not fixed** (exploitable in the modified version) |
| **V6** / CWE-639, CWE-862 | No Semgrep rule; manual review; transcript: other user's reservation cancelled | Any registered user cancels any reservation; state change via GET. **High** | Ownership check, use POST/DELETE. **Not fixed** |
| **V7** / CWE-79 (stored) | No Semgrep rule; manual review; sanitizer leaves `"`; jsdom shows live `onerror` | Admin-planted script runs for every visitor. **Medium** | `setAttribute`, URL validation, CSP. **Not fixed**; no browser test |
| **R1** `IamAdmin` | Manual review; live admin and non-admin test | No flaw found. **Rejected** | None needed; deny-by-default hardening |
| **R2** regex / CWE-1333 | Semgrep `detect-redos` (`:237`); timing test | No slowdown seen. **Inconclusive** | None |

**Summary of verification.** Fixes for V1, V2 and V4 were implemented and retested by replaying the original request against the modified version, which meets the handout requirement of at least two. V3 is fixed according to the source but was not retested in a browser. V5, V6 and V7 are not fixed.

**Residual risks.** (1) The three unfixed findings above. (2) No CSRF token anywhere (CWE-352 [8]); `SameSite=Strict` reduces but does not replace it, and V6 uses a state-changing GET. (3) No rate limiting or lockout on `/login`. (4) Tokens live 24 hours and there is no revocation. (5) `console.log(req.user)` writes session data to the log. (6) Retests of V3 and V7 in a real browser are still open.

## 6. Conclusion

We confirmed all four originally documented vulnerabilities in the vulnerable version. The fixes for V1, V2 and V4 stop the original payloads in the modified version, shown by replaying identical requests. V3 was removed at the source, but not retested in a browser, and the modified version still renders database fields unsafely (V7). The modified version is not secure: V5, V6 and V7 remain exploitable. We also reclassified the XSS issue from reflected to DOM-based and showed that it is a self-XSS case, and we tested and rejected a suspected flaw in `IamAdmin`. Priority next steps: add authorization to `/update_reservations:id`, add an ownership check to `/delete_reservations:id`, encode attribute values, and add CSRF protection. 

For more information and Clear photo, check out our GitHub repository: [https://github.com/adel511CY/Digital-Library](https://github.com/adel511CY/Digital-Library).

## References
1. MITRE, "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')." [Online]. Available: https://cwe.mitre.org/data/definitions/89.html
2. MITRE, "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')." [Online]. Available: https://cwe.mitre.org/data/definitions/79.html
3. MITRE, "CWE-287: Improper Authentication." [Online]. Available: https://cwe.mitre.org/data/definitions/287.html
4. MITRE, "CWE-312: Cleartext Storage of Sensitive Information." [Online]. Available: https://cwe.mitre.org/data/definitions/312.html
5. MITRE, "CWE-565: Reliance on Cookies without Validation and Integrity Checking." [Online]. Available: https://cwe.mitre.org/data/definitions/565.html
6. MITRE, "CWE-862: Missing Authorization." [Online]. Available: https://cwe.mitre.org/data/definitions/862.html
7. MITRE, "CWE-639: Authorization Bypass Through User-Controlled Key." [Online]. Available: https://cwe.mitre.org/data/definitions/639.html
8. MITRE, "CWE-352: Cross-Site Request Forgery (CSRF)." [Online]. Available: https://cwe.mitre.org/data/definitions/352.html
9. MITRE, "CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute." [Online]. Available: https://cwe.mitre.org/data/definitions/614.html
10. MITRE, "CWE-1333: Inefficient Regular Expression Complexity." [Online]. Available: https://cwe.mitre.org/data/definitions/1333.html
11. OWASP, "SQL Injection Prevention Cheat Sheet." [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
12. OWASP, "DOM based XSS Prevention Cheat Sheet." [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html
13. OWASP, "Web Security Testing Guide." [Online]. Available: https://owasp.org/www-project-web-security-testing-guide/
14. Semgrep, Inc., "Semgrep Documentation." [Online]. Available: https://semgrep.dev/docs/
15. OpenJS Foundation, "Express.js: Production Best Practices: Security." [Online]. Available: https://expressjs.com/en/advanced/best-practice-security.html
16. OpenJS Foundation, "Express 5.x API Reference: res.cookie()." [Online]. Available: https://expressjs.com/en/api.html#res.cookie
17. M. Jones, J. Bradley and N. Sakimura, "JSON Web Token (JWT)," IETF RFC 7519, May 2015. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7519
