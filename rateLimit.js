// src/middleware/rateLimit.js
const rateLimit = require("express-rate-limit");

// Login attempts: 8 per 15 minutes per IP. Combined with the per-account
// lockout in the auth route (see routes/auth.js), this makes both
// distributed and single-account brute-forcing impractical.
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 8,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many login attempts. Please wait a few minutes and try again." },
});

// Registration: prevents scripted mass account creation.
const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many accounts created from this network. Please try again later." },
});

// General API traffic.
const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many requests. Please slow down." },
});

module.exports = { loginLimiter, registerLimiter, apiLimiter };
