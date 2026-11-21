# V1 — Login SQL Injection: Dynamic Testing Evidence

Both applications were installed locally (`npm ci`, using each directory's own lockfile), seeded with disposable test accounts (`admin`/`admin`, `alice`/`alicepw`), and run on `http://localhost:3000/`.

## Vulnerable application — bypass succeeds

**Request 1 (JSON body):**
```
POST /login
{"username":"admin","password":"x' OR 1=1 -- "}
```
**Response:**
```
HTTP/1.1 200 OK
Set-Cookie: webisTheBest=j%3A%7B%22exp%22%3A1795295204%2C%22userid%22%3A1%2C%22username%22%3A%22admin%22%7D; Max-Age=86400; Path=/; HttpOnly; SameSite=Strict
{"success":true,"message":"Registration successful"}
```

**Request 2 (classic form-encoded payload, matching the project's own Figure 14 test shape):**
```
POST /login
Content-Type: application/x-www-form-urlencoded
username=admin&password='OR 1=1 --
```
**Response:**
```
HTTP/1.1 200 OK
Set-Cookie: webisTheBest=j%3A%7B%22exp%22%3A1795295208%2C%22userid%22%3A1%2C%22username%22%3A%22admin%22%7D; ...
{"success":true,"message":"Registration successful"}
```

Both payloads bypass authentication and return a valid admin session cookie (`userid: 1`), with no knowledge of the real password.

## Baseline (control) — normal wrong password, correctly rejected

```
POST /login  {"username":"admin","password":"wrongpw"}
→ HTTP/1.1 400 Bad Request   {"errors":["invalid password OR username "]}
```

## Modified application — retest

**Same injection payload replayed:**
```
POST /login  {"username":"admin","password":"x' OR 1=1 -- "}
→ HTTP/1.1 400 Bad Request   {"errors":["invalid password OR username "]}
```

**Real password still works normally:**
```
POST /login  {"username":"admin","password":"admin"}
→ HTTP/1.1 200 OK
Set-Cookie: webisTheBest=eyJhbGciOiJIUzI1NiIs...  (three-part JWT, not a bare JSON object)
```

**Conclusion:** the injection payload is rejected post-fix; a correct password still authenticates normally. Fix verified by direct retest.

## Related, separate finding: plaintext password storage (vulnerable version)

`The APPS/web vulnerability/server.js` lines 257–261 store the submitted password directly into `password_hash`, with the bcrypt hashing lines present but commented out. The modified version (`server.js:264`) uses `bcrypt.hashSync`. Not separately re-exploited dynamically (superseded by the V1 retest above); confirmed by direct source inspection of both files.
