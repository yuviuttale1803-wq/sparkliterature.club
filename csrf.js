// src/middleware/csrf.js
// Double-submit-cookie CSRF protection:
// 1. GET /api/auth/csrf-token issues a random token, set as a readable
//    (non-HttpOnly) cookie AND returned in the JSON body.
// 2. The frontend must send that token back in an X-CSRF-Token header on
//    every state-changing request (POST/PUT/PATCH/DELETE).
// 3. This middleware rejects the request unless the header matches the
//    cookie. A cross-site form/script can trigger a request with the
//    cookie attached automatically, but it cannot read the cookie value to
//    put it in a custom header (browsers block cross-origin cookie reads) -
//    that mismatch is what stops CSRF.
const crypto = require("crypto");

const COOKIE_NAME = "csrf_token";

function issueToken(req, res) {
  const token = crypto.randomBytes(32).toString("hex");
  res.cookie(COOKIE_NAME, token, {
    httpOnly: false,
    sameSite: "lax",
    secure: process.env.COOKIE_SECURE === "true",
    path: "/",
  });
  return token;
}

function verifyCsrf(req, res, next) {
  const safeMethods = ["GET", "HEAD", "OPTIONS"];
  if (safeMethods.includes(req.method)) return next();

  const cookieToken = req.cookies ? req.cookies[COOKIE_NAME] : null;
  const headerToken = req.get("X-CSRF-Token");
  if (!cookieToken || !headerToken || cookieToken !== headerToken) {
    return res.status(403).json({ error: "Invalid or missing CSRF token." });
  }
  next();
}

module.exports = { issueToken, verifyCsrf, COOKIE_NAME };
