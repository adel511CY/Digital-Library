# V4 — Cookie Manipulation and Session Integrity: Dynamic Testing Evidence

## Vulnerable application — forged cookie grants admin access

```
(real login as non-admin test account "alice")
Real cookie: j:{"exp":...,"userid":2,"username":"alice"}
GET /IS_I_am_Good → {"IS":false}

(hand-forged cookie, no login, no signature)
Forged cookie: j:{"exp":9999999999,"userid":1,"username":"admin"}
GET /IS_I_am_Good → {"IS":true}
GET /admin         → HTTP/1.1 200 (admin page served)
```

No signature, no server-side secret, and no prior admin credential were used — `userid` was set to `1` by hand in a plain JSON string.

## Modified application — retest

```
(identical forged, unsigned cookie replayed)
GET /IS_I_am_Good → {"IS":false}
GET /admin         → HTTP/1.1 302 Found, Location: /   (access denied)

(fake alg:none-style JWT shape)
Cookie: eyJhbGciOiJub25lIn0.eyJ1c2VyaWQiOjF9.
GET /IS_I_am_Good → {"IS":false}
```

`jwt.verify()` rejects both forgery attempts; `req.user` falls back to `false` inside the `try/catch` in the global middleware (`server.js:92-107`).

**Conclusion:** privilege escalation via hand-crafted cookie confirmed in the vulnerable version; blocked in the modified version by signature verification, confirmed by direct retest with the identical payload.

## Supporting note on CSRF

`sameSite: "strict"` on the modified cookie reduces cross-site request exposure but does not by itself constitute CSRF protection (no CSRF token exists in this application, confirmed in both this assessment's and the project's own Semgrep scans — see `../semgrep/`).
