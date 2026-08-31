# Security Audit Report — Spark Literature Club (rebuild)

This audit was performed against the full rebuilt source (backend + the
served frontend) after implementation. Each item below states what was
checked, how it was checked, and the result.

## 1. Hardcoded credentials, secrets, tokens, API keys

**Checked:** grepped the entire `src/` and `public/` tree for
password/PIN/secret/API-key literal assignments.

**Result: Clean.** No credentials of any kind exist in source. The only
places a PIN ever appears are (a) in-memory during a request, before being
hashed or compared, and (b) interactively typed into the terminal by
`scripts/setup-superadmin.js`, which never writes it anywhere but the
hashed database column. `SESSION_SECRET` is read only from the environment
(`process.env.SESSION_SECRET`) and the server refuses to start if it's
missing or left at the placeholder value.

## 2. Unsafe `localStorage`/`sessionStorage` authentication

**Checked:** grepped the frontend for any `localStorage`/`sessionStorage`
usage.

**Result: Clean.** Neither API is used anywhere. All auth state lives in an
HTTP-only session cookie the browser can't read or write via JavaScript,
and the server is the sole source of truth for who's logged in and what
role they hold.

## 3. Insecure authorization checks

**Checked:** enumerated every `POST`/`PATCH`/`DELETE` route in every router
file and confirmed each carries the correct `requireAuth`/`requireRole(...)`
middleware, or (for the two borrow-return routes, where authorization is
ownership-based rather than role-based) an equivalent in-handler check.

**Result: Clean, with one design note.** Every mutating route is protected.
`POST /api/borrows/:id/return` and `DELETE /api/borrows/:id` intentionally
use `requireAuth` only, because eligibility there depends on *who owns the
record* (or staff status), not role alone — that check happens inside the
handler against `req.user.id`, not against anything the client asserts.
The frontend never decides admin/super-admin status for itself; every
dashboard, list, and action button is gated by what the server actually
returns and accepts.

## 4. Exposed database credentials

**Not applicable in the delivered form** — this build uses a local SQLite
file (no network-facing DB credentials to leak). If you migrate to
Postgres/MySQL per the scale note in the README, make sure the connection
string goes in an environment variable, never in source, and audit that at
migration time.

## 5. Dangerous code: `eval()`, unsafe HTML injection, unvalidated uploads

**`eval()` / `new Function()`:** grepped for both across backend and
frontend. **Result: none found anywhere.**

**HTML injection (XSS):** the frontend builds its UI as HTML strings
assigned to `innerHTML` (a deliberate, framework-free design choice). Every
call site that inserts user-originated data (titles, names, descriptions,
contact numbers, categories, audit-log actions/targets, request messages,
etc.) was individually traced and confirmed to route through the shared
`esc()` HTML-escaping helper before insertion — including values pre-filled
into `<input value='...'>` attributes on edit forms, where `esc()`'s
escaping of both `'` and `"` prevents attribute-breakout. Toast messages
are escaped centrally at their single render point
(`renderToastOnly`), so every `showToast()` call site is safe by
construction regardless of whether the caller pre-escaped its message.
Two fields (`quantity`, `date`) are inserted unescaped, but both are
constrained server-side — `quantity` is coerced with `parseInt`, and `date`
is rejected by the backend unless it matches `^\d{4}-\d{2}-\d{2}$` — so
neither can carry a payload even without client-side escaping.
The backend additionally escapes stored free text via `escapeHtml()` in
`validate.js` as defense-in-depth (belt-and-braces alongside the frontend's
own escaping, per that module's comment).

**Unvalidated uploads:** covered in detail under item 6 below.

## 6. File upload validation

**Checked:** read through `middleware/upload.js` and every route using it.

**Result:**
- File type is checked twice — once by declared MIME type (fast reject),
  and again by reading the actual file bytes (`sniffRealType`) and matching
  JPEG/PNG/WEBP magic-byte signatures, so a renamed non-image file is
  rejected even if its `Content-Type` header lies.
- File size is capped (1.5MB by default, configurable via
  `MAX_UPLOAD_BYTES`).
- Filenames are never derived from user input — each upload gets a fresh
  `crypto.randomUUID()` filename with a fixed, safe extension, which rules
  out path traversal (`../../etc`) and filename-collision/overwrite
  attacks.
- Uploaded files are served only as static assets via `express.static`
  (`dotfiles: "deny"`) — the server never executes anything from the
  uploads directory, so even a successfully-disguised script has nowhere
  to run.

## 7. SQL / NoSQL injection

**Checked:** every database call in every route file, searching
specifically for any string concatenation or template-literal
interpolation of request data into a SQL string.

**Result: Clean.** Every query goes through `better-sqlite3` prepared
statements with `?` placeholders — parameters are always passed as bind
values via `.run(...)`/`.get(...)`/`.all(...)` arguments, never concatenated
into the SQL text. The only `+` operators found near SQL strings are
numeric arithmetic inside the query itself (e.g.
`available_quantity + 1`), not string building from user input.

## 8. CSRF

Implemented as a double-submit cookie: a random token is issued via
`GET /api/auth/csrf-token` (readable, non-HttpOnly cookie + JSON body), and
every state-changing request must echo it back in an `X-CSRF-Token` header,
which the middleware checks against the cookie value. A forged cross-site
request can ride the session cookie automatically but can't read the CSRF
cookie to reproduce it in a header, which is what blocks the attack.

## 9. Rate limiting / brute-force protection

Login is limited to 8 attempts per 15 minutes per IP, and additionally
locks the *specific account* for 15 minutes after 6 consecutive failed PIN
attempts against it — the combination stops both a distributed
password-spray and a focused attack on one account. Registration and
general API traffic have their own, looser limits to blunt scripted abuse
without affecting normal use.

## 10. Session security

Sessions are opaque IDs backed by server-side storage (SQLite via
`connect-sqlite3`), not JWTs or anything the client can decode or forge.
Cookies are `HttpOnly` (unreadable to JavaScript, which blocks token theft
via XSS even if one were somehow introduced later), `SameSite=Lax`, and
`Secure` whenever `COOKIE_SECURE=true` (which the README instructs you to
set in production). Sessions expire after 12 hours. Logout destroys the
server-side session record, not just the cookie.

## 11. IDOR (Insecure Direct Object Reference)

Every route that accepts an `:id` re-derives what that id is allowed to
touch from the database and the authenticated session — never from a role
or ownership flag the client sends. Concretely: a student's borrow-return
and delete-record routes are scoped with `AND user_id = ?` (their own
session id) in the SQL `WHERE` clause itself, not just in application
logic before the query — so even a crafted request for someone else's
borrow-record id matches zero rows rather than leaking or mutating it.

## What this audit does **not** cover

- **No live testing was performed.** This sandbox has no network access, so
  `npm install` cannot reach the registry here and the server has not
  actually been started or exercised end-to-end. Everything above is a
  static/source review, not a penetration test. Please run it yourself
  locally and smoke-test the flows listed in your original request
  (registration, login for each role, borrowing/returning, admin actions,
  logout) before trusting it with real users.
- **Dependency vulnerabilities.** Run `npm audit` after `npm install` and
  keep dependencies updated; a source review can't catch a CVE in a
  third-party package.
- **Infrastructure-level hardening** (firewall rules, OS patching, DB
  backups, log monitoring) is outside this application's code and is on
  you or your hosting platform.
