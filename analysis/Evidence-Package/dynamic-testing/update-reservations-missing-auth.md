# Missing Authorization on `POST /update_reservations:id` — Evidence

Route (identical in both versions, `server.js:449` vulnerable / `server.js:452` modified): no `logIN` or `IamAdmin` middleware attached.

```
(as admin) GET /get_all_reservations
→ reservation #1: status="pending", admin_notes="secret admin note about alice"

(completely unauthenticated — no Cookie header sent at all)
POST /update_reservations1
{"status":"approved","notes":"APPROVED BY ANONYMOUS ATTACKER - no login, no cookie"}
→ HTTP/1.1 200 OK   {"success":true,"message":"update successful"}

(as admin, after) GET /get_all_reservations
→ reservation #1: status="approved", admin_notes="APPROVED BY ANONYMOUS ATTACKER - no login, no cookie"
```

Both `status` and `admin_notes` were changed by a request carrying no cookie/session of any kind. `status` and `notes` are passed through `sanitizeHTML(..., {allowedTags: [], allowedAttributes: {}})` before storage, which rules out a stored-XSS variant of this bug (HTML tags are stripped) but does not touch the authorization gap itself.

**Status: Confirmed — Not Fixed** in the modified version. Tested against the running, locally hosted application only.
