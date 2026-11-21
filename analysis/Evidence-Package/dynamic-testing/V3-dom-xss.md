# V3 — DOM-Based XSS: Reproduction Evidence

## Source-to-sink trace (vulnerable version)

`The APPS/web vulnerability/views/books.html`, lines 124–131:
```js
function zz(query){
    document.getElementById("yourSerch").innerHTML = `
        <div class="card" id="yourSerch">
            <h2>Available Books</h2>
            ${!query ? "" : `<h4>your search is ${query}</h4>`}
        </div>
    `;
}
```
The query travels: search box → `fetch()` → JSON response's own `query` field → `zz()` → `element.innerHTML`. The server never re-renders server-side HTML with the payload embedded — the injection happens entirely in the browser's own DOM via client-side JavaScript. This is **DOM-based XSS** (the project's own documentation calls it "Reflected XSS"; that term describes a different mechanism and is not an accurate description of this data flow).

## Headless DOM (jsdom) reproduction of the parsing step

Documented payload: `p' --"><img src="x" onerror="alert('Adel almquti')">`

```js
const { JSDOM } = require("jsdom");
const dom = new JSDOM(`<div id="yourSerch"></div>`, { runScripts: "dangerously" });
// ... exact zz() function copied verbatim from books.html ...
zz(`p' --"><img src="x" onerror="alert('Adel almquti')">`);
```

**Output:**
```
h4.childNodes: [ TEXT("your search is p' --\">"), ELEMENT<IMG> ]
img.getAttribute('onerror'): alert('Adel almquti')
img instanceof HTMLImageElement: true
```

This confirms the payload is parsed into a genuine, live `<img>` DOM element with a working `onerror` attribute — not merely displayed as inert text. jsdom does not implement image network loading, so it cannot itself fire the `onerror` event (a tool limitation, not a security conclusion); a real browser's failed image load fires it immediately, which is exactly what the project's own Figure 8 screenshot (cited in the main report) shows in a live browser.

## Modified version — remaining sinks

The `zz()` search-echo function is removed entirely. Two `innerHTML` sinks remain in `views/books.html` (lines 160 and 200), rendering `book.image_url`, `book.title`, `book.author`, `book.description` from the database. `ValidationBook` (`server.js:295-310`) strips HTML tags from these fields via `sanitize-html` before storage. This stops tag-based injection but not attribute-breakout injection — see `image-url-attribute-xss.md` in this folder for a confirmed, reproduced gap in this specific mitigation.
