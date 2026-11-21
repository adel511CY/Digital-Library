# Source-Review Notes: `IamAdmin` Logic and JWT Secret in Git History

## `IamAdmin` middleware — investigated, not confirmed

The assignment brief's own Section 8.1 hypothesizes a bug of the shape `if (!is_admin == 1)`, reasoning that this would always evaluate false (since `!` binds tighter than `==` and a DB-row object is truthy), so the check would never actually block anyone.

**Actual code**, identical in both `The APPS/web vulnerability/server.js` and `The APPS/web/server.js`, lines 137–144:
```js
function IamAdmin (req , res ,next){
    const sqlstatment = db.prepare("SELECT is_admin FROM users WHERE id = ?")
    const is_admin = sqlstatment.get(req.user.userid)
    if (is_admin.is_admin == 0){
        return res.redirect("/")
    }
    next()
}
```
This checks the row's `is_admin` **field**, not the row object's truthiness. The hypothesized line does not appear anywhere in the supplied source.

**Live verification:**
```
(as "alice", non-admin) GET /admin           → 302 Found → /          (denied)
(as "alice", non-admin) POST /create_book    → 302 Found → /          (denied, via urllib auto-redirect-to-GET)
(as "admin", real admin) GET /admin          → 200 OK, admin page served
```
Node.js was also used to directly evaluate the condition against both a real DB row and a hypothetical undefined result, confirming the precedence reasoning is correct *in the abstract* but does not apply to this actual code, because this code was never written with the `!is_admin == 1` shape in the first place.

**Conclusion:** False Positive relative to the assignment brief's assumption. The middleware is correct in both implementations.

## JWT secret (`JWTSSS`) — Git history check

- `The APPS/web/.env` is tracked in the repository's Git history. `git log --all --oneline -- '*.env'` against a fresh clone of `https://github.com/adel511CY/Digital-Library` shows it present since the project's first two commits (`91fb226`, `2a820bf`).
- The repository's `HEAD` (commit `883577d`) matches the supplied ZIP archive exactly — confirmed with a full `diff -r` of `The APPS/` between the clone and the ZIP.
- The secret **value itself was never printed, logged, or stored in any report file.** Only its length (30 characters) and a truncated SHA-256 prefix were compared, confirming the ZIP's `.env` value is identical to the value committed to the repository — without revealing what that value is.
- `.gitignore` at the repository root has no rule excluding `.env`.
- **Whether the GitHub repository itself is public could not be confirmed.** An unauthenticated request to `https://api.github.com/repos/adel511CY/Digital-Library` returned `403 Forbidden`, which is consistent with either a private repository or an unrelated API/auth restriction, and is not conclusive either way.

**Recommendation, regardless of the visibility answer:** rotate `JWTSSS`, add `.env` to `.gitignore`, and remove the file from Git history (e.g., with `git filter-repo` or BFG Repo-Cleaner), since a committed secret should be treated as compromised once it has ever been pushed.

## Missing Evidence

- Confirmation of the repository's actual public/private visibility setting — this must be checked directly in the repository's own GitHub settings by someone with access to the account; it could not be obtained from this environment.
