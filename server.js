// src/server.js
require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const helmet = require("helmet");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const path = require("path");

const { loadUser } = require("./middleware/auth");
const { verifyCsrf } = require("./middleware/csrf");
const { apiLimiter } = require("./middleware/rateLimit");
const { runRetentionCleanup } = require("./retention");
const { UPLOAD_DIR } = require("./middleware/upload");

const app = express();
app.set("trust proxy", 1); // needed for secure cookies + rate limiting behind a reverse proxy (Render/Railway/nginx)

const isProd = process.env.NODE_ENV === "production";
const cookieSecure = process.env.COOKIE_SECURE === "true";

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET === "REPLACE_WITH_A_LONG_RANDOM_VALUE") {
  console.error("FATAL: SESSION_SECRET is not set (or still the placeholder) in your .env file.");
  console.error("Generate one with: node -e \"console.log(require('crypto').randomBytes(48).toString('hex'))\"");
  process.exit(1);
}

// --- security headers ---
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        imgSrc: ["'self'", "data:"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"], // the frontend uses inline <style> - see README for a stricter alternative
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
  })
);

// --- CORS: only the configured frontend origin(s) may call this API with credentials ---
const allowedOrigins = (process.env.CORS_ORIGIN || "").split(",").map((s) => s.trim()).filter(Boolean);
app.use(
  cors({
    origin: function (origin, cb) {
      if (!origin) return cb(null, true); // same-origin / server-to-server / curl
      if (allowedOrigins.includes(origin)) return cb(null, true);
      cb(new Error("Not allowed by CORS"));
    },
    credentials: true,
  })
);

app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());
app.use(apiLimiter);

// --- sessions, stored server-side in SQLite (not in the cookie itself) ---
app.use(
  session({
    store: new SQLiteStore({ db: "sessions.sqlite", dir: path.dirname(process.env.DB_PATH || "./data/spark.db") }),
    name: "connect.sid",
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: cookieSecure, // true in production over HTTPS - see .env.example
      sameSite: "lax",
      maxAge: 12 * 60 * 60 * 1000, // 12 hour session expiration
    },
  })
);

app.use(loadUser);
app.use(verifyCsrf);

// --- static file serving for uploaded images (never executed, just served as static assets) ---
app.use("/uploads", express.static(path.resolve(UPLOAD_DIR), { maxAge: "7d", index: false, dotfiles: "deny" }));

// --- static frontend, served from the same origin as the API. This is what
// lets a beginner deploy this as a single service with no CORS setup and no
// cross-site cookie issues - the browser sees the API and the page as the
// same site. If you later split the frontend onto its own domain, remove
// this block and set window.SPARK_API_BASE + CORS_ORIGIN instead. ---
app.use(express.static(path.join(__dirname, "..", "public"), { index: false }));

// --- routes ---
app.use("/api/auth", require("./routes/auth"));
app.use("/api/users", require("./routes/users")); // includes PATCH /api/users/me for self-profile edits
app.use("/api/admins", require("./routes/admins"));
app.use("/api/books", require("./routes/books"));
app.use("/api/borrows", require("./routes/borrows"));
app.use("/api/events", require("./routes/events"));
app.use("/api/projects", require("./routes/projects"));
app.use("/api/requests", require("./routes/requests"));
app.use("/api/settings", require("./routes/settings"));
app.use("/api/audit", require("./routes/audit"));
app.use("/api/stats", require("./routes/stats"));

app.get("/api/health", (req, res) => res.json({ ok: true }));

// Anything that isn't /api/* or /uploads/* falls through to the frontend
// page itself (it's a single-page app with its own client-side routing).
app.get(/^(?!\/api|\/uploads).*/, function (req, res) {
  res.sendFile(path.join(__dirname, "..", "public", "index.html"));
});

// central error handler - never leak stack traces to the client
app.use(function (err, req, res, next) {
  if (err && err.message === "Not allowed by CORS") {
    return res.status(403).json({ error: "Origin not allowed." });
  }
  if (err && err.name === "MulterError") {
    return res.status(400).json({ error: err.message });
  }
  console.error(err);
  res.status(500).json({ error: "Something went wrong." });
});

runRetentionCleanup();
setInterval(runRetentionCleanup, 60 * 60 * 1000);

const PORT = process.env.PORT || 4000;
app.listen(PORT, function () {
  console.log("Spark Literature Club API listening on port " + PORT + (isProd ? " [production]" : " [development]"));
});
