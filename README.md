# Spark Literature Club — Production Backend & Frontend

This is the secure, database-backed rebuild of Spark Literature Club. It
replaces the old `localStorage`-only prototype with a real Node.js/Express
API, a SQLite database, hashed credentials, and server-side authorization.

## What changed from the old prototype

- **No more client-side "authentication."** The old version stored users and
  PINs in the browser and decided roles in JavaScript anyone could edit.
  Now every login, every role check, and every permission decision happens
  on the server, backed by a real database.
- **PINs are hashed** with bcrypt before they're ever written to disk. The
  server never sends a hash to the browser, and there's no way to recover a
  PIN from the database - only verify a guess against it.
- **No hardcoded admin credentials anywhere in the source.** The first
  Super Admin is created by running a script directly on the server; see
  "Creating the first Super Admin" below.
- **Sessions, not trust.** Login state lives in an HTTP-only cookie tied to
  a server-side session record - JavaScript in the browser (and therefore
  an attacker's injected script) can't read or forge it.

## Project layout

```
spark-backend/
  src/
    server.js          - app entry point, security middleware, route wiring
    db.js               - SQLite schema + connection
    audit.js            - audit-log helper
    retention.js         - auto-purge of old return records (3-day / 30-day rules)
    validate.js          - shared input validators
    middleware/
      auth.js             - session loading + role-based access control
      csrf.js              - CSRF token issuance/verification
      rateLimit.js         - login/registration/API rate limits
      upload.js            - safe image upload handling
    routes/               - one file per resource (auth, users, admins, books, ...)
    scripts/
      setup-superadmin.js  - one-time, offline first-admin creation
  public/
    index.html            - the frontend (served by the same server)
  .env.example            - copy to .env and fill in real values
```

The frontend is a single static HTML file served by the same Express app,
so in the simplest deployment there is only **one** service to run and no
cross-origin cookie complications.

## Local setup

1. Install [Node.js](https://nodejs.org) 18 or later.
2. Open a terminal in `spark-backend/` and run:
   ```
   npm install
   cp .env.example .env
   ```
3. Open `.env` and set `SESSION_SECRET` to a long random value:
   ```
   node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
   ```
   Paste the output in as `SESSION_SECRET=...`.
4. Create the first Super Admin (see below) - do this before starting the
   server for the first time, or any time after; it only works once.
5. Start the server:
   ```
   npm start
   ```
6. Open `http://localhost:4000` in a browser. That's the whole app - login,
   registration, the library, dashboards, everything.

## Creating the first Super Admin

Never put credentials in the source code. Instead, from the `spark-backend`
folder, run:

```
npm run setup-superadmin
```

This prompts you, right there in the terminal, for a name, a login contact
number, and a PIN. It hashes the PIN before storing it and refuses to run a
second time once a Super Admin already exists - so there's no standing
"create an admin" door left open in the running app. Do this once, on the
machine (or server) that has direct access to the database file, and use
those credentials on the Admin/Super Admin login screen afterward.

If you ever need to create it again on a fresh deployment (a new empty
database), just run the same command again there.

## Deployment (beginner-friendly path)

This app needs a place that can run a persistent Node.js process (not a
static-only host) since it has its own server and local SQLite database
file. Render and Railway both offer a free/cheap tier well-suited to this
and don't require you to manage a server yourself.

### Fastest path: Render Blueprint (recommended)

This project includes `render.yaml`, which tells Render how to configure
everything automatically - the web service, the persistent disk for your
database and uploads, and even generates `SESSION_SECRET` for you.

1. Create a free [GitHub](https://github.com) account if you don't have
   one, create a new repository, and push the **contents of this
   `spark-backend` folder** to it (so `package.json` and `render.yaml` sit
   at the repo root).
2. Create a free [Render](https://render.com) account.
3. In Render, click **New > Blueprint**, and connect the repository you
   just pushed. Render reads `render.yaml` and sets everything up for you.
4. Click **Apply** / **Deploy**. Wait a few minutes for the build to finish.
5. Once it's live, open the **Shell** tab on the service and run:
   ```
   npm run setup-superadmin
   ```
   to create your first Super Admin.
6. Render gives you a URL like `https://spark-literature-club.onrender.com`
   - that's your live site. Open it in a browser and log in.

That's the entire process on your end - no manual environment variable
typing required, since the blueprint sets `NODE_ENV`, `COOKIE_SECURE`,
`SESSION_SECRET`, `DB_PATH`, and `UPLOAD_DIR` for you.

### Manual path (if you'd rather configure it yourself, or use Railway)

1. Push this project to a GitHub repository. **Do not commit your `.env`
   file** - `.gitignore` already excludes it.
2. On Render, create a new **Web Service** and point it at your repo,
   with the root/build directory set to `spark-backend/`.
3. Build command: `npm install`
   Start command: `npm start`
4. Under **Environment Variables**, add everything from your `.env` file:
   - `SESSION_SECRET` - a new long random value (generate one the same way
     as above; use a different value than your local one)
   - `NODE_ENV=production`
   - `COOKIE_SECURE=true` (Render/Railway serve over HTTPS automatically)
   - `DB_PATH=/data/spark.db` (see the persistent disk note below)
   - `UPLOAD_DIR=/data/uploads`
   - `CORS_ORIGIN=` (leave blank/unset - not needed for the default
     same-origin deployment described here)
5. **Add a persistent disk.** SQLite and the uploaded images are regular
   files - on most cloud platforms, the filesystem resets on every deploy
   unless you attach persistent storage. Render and Railway both offer a
   "disk"/"volume" you can mount at, e.g., `/data`. Point `DB_PATH` and
   `UPLOAD_DIR` at paths inside that mounted disk (as shown above) so your
   data survives restarts and redeploys.
6. Deploy. Once it's live, open a **Shell** tab on the service (Render and
   Railway both provide one) and run:
   ```
   npm run setup-superadmin
   ```
   right there on the live server, to create your first Super Admin against
   the production database.
7. Visit your service's URL - that's the whole app, frontend and backend
   together.

### HTTPS

Render and Railway both terminate HTTPS for you automatically on their
provided domain - you don't need to set up certificates yourself. Just make
sure `COOKIE_SECURE=true` is set in production, or the session cookie won't
be marked `Secure` and browsers will handle it less safely.

If you deploy elsewhere (a plain VPS), put a reverse proxy like Caddy or
nginx in front of the Node process and use [Let's Encrypt](https://letsencrypt.org/)
(Caddy does this automatically) - never serve login traffic over plain
HTTP in production.

### Updating the app later

1. Push your changes to GitHub.
2. Render/Railway redeploy automatically on push (or trigger a manual
   deploy from their dashboard).
3. Because your database and uploads live on the persistent disk, existing
   users, books, and everything else survive the redeploy untouched.
4. If you ever change the database schema (add a new table/column), you'll
   need to write a small migration - this project's `db.js` only creates
   tables that don't already exist, so it won't destroy existing data, but
   it also won't automatically alter existing tables. For a club-scale app,
   the simplest path is usually to add new columns manually with a one-off
   script when needed.

## Environment variables reference

See `.env.example` for the full list with explanations. The three you must
set with real values before going to production are `SESSION_SECRET`,
`COOKIE_SECURE=true`, and (if you split frontend/backend onto different
domains) `CORS_ORIGIN`.

## A note on scale

SQLite is genuinely fine for a single club's usage level (this is the same
database engine used inside most phones and browsers). If this ever grows
to many concurrent admins hammering the write path at once, migrating to
PostgreSQL is a reasonable next step - the query layer in `src/routes/` is
written with plain SQL and prepared statements, so the migration is
mechanical rather than a rewrite.
