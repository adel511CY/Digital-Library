# Missing Ownership Check (IDOR) on `GET /delete_reservations:id` — Evidence

Found by enumerating every `app.get`/`app.post` route in `server.js` rather than relying only on the routes named in the project's own documentation. Present, unchanged, in both versions (`server.js:536` vulnerable / `server.js:539` modified):

```js
app.get("/delete_reservations:id" , logIN , (req,res) =>{
    const sqldeletestatment = db.prepare("UPDATE reservations SET  status = 'cancelled' WHERE id = ?")
    sqldeletestatment.run(req.params.id)
    res.json({ success: true })
})
```

`logIN` requires a valid session but never checks that the session's user owns the reservation, and `IamAdmin` is not applied either.

## Reproduction

A second, unrelated test account ("bob") with zero reservations of his own was registered and used to cancel a reservation belonging to a different user ("alice"):

```
(as admin, before) GET /get_all_reservations
→ reservation #1: user_id=2 (alice), status="approved"

(as bob — owns no reservations) GET /delete_reservations1
→ HTTP/1.1 200 OK   {"success":true}

(as admin, after) GET /get_all_reservations
→ reservation #1: user_id=2 (alice), status="cancelled"
```

Bob's session has no relationship to reservation #1, yet the request succeeded.

Additionally, this is a `GET` route performing a state change, which a browser will trigger automatically for an `<img>` tag or a plain link — no form submission or script execution is required to trigger it cross-site against a logged-in victim.

**Status: Confirmed — Not Fixed**, present in both versions. Tested against the running, locally hosted application only.
