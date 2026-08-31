// src/routes/auth.js
const express = require("express");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const db = require("../db");
const { issueToken } = require("../middleware/csrf");
const { loginLimiter, registerLimiter } = require("../middleware/rateLimit");
const { isContact, isPin, isNonEmptyString, isRole } = require("../validate");

const router = express.Router();

const LOCK_THRESHOLD = 6; // failed attempts before a temporary account lock
const LOCK_MINUTES = 15;

function publicUser(row) {
  // Never send the pin_hash (or anything else sensitive) to the frontend.
  return {
    id: row.id,
    name: row.name,
    role: row.role,
    department: row.department,
    semester: row.semester,
    contact: row.contact,
    personalContact: row.personal_contact,
  };
}

// GET /api/auth/csrf-token - call this once on page load before any POST.
router.get("/csrf-token", function (req, res) {
  const token = issueToken(req, res);
  res.json({ csrfToken: token });
});

// POST /api/auth/register  { name, department, semester, contact, pin, role }
// role must be 'student' or 'teacher' - this endpoint can never create an
// admin or super_admin account. Admins are created only by an existing
// Super Admin via the authenticated /api/admins route, and the very first
// Super Admin is created only via the offline CLI setup script.
router.post("/register", registerLimiter, function (req, res) {
  const { name, department, semester, contact, pin, role } = req.body || {};

  if (!isNonEmptyString(name, 120) || !isNonEmptyString(department, 120) || !isNonEmptyString(semester, 30)) {
    return res.status(400).json({ error: "Please fill in all required fields." });
  }
  if (!isContact(contact)) {
    return res.status(400).json({ error: "Contact number must be exactly 10 digits." });
  }
  if (!isPin(pin)) {
    return res.status(400).json({ error: "PIN must be 4-8 digits." });
  }
  if (!isRole(role)) {
    return res.status(400).json({ error: "Invalid account type." });
  }

  const existing = db.prepare("SELECT id FROM users WHERE contact = ?").get(contact.trim());
  if (existing) {
    return res.status(409).json({ error: "An account with this contact number already exists." });
  }

  const id = "u_" + crypto.randomUUID();
  const pinHash = bcrypt.hashSync(pin, 12);
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO users (id, name, role, department, semester, contact, personal_contact, pin_hash, status, created_at)
     VALUES (?, ?, ?, ?, ?, ?, '', ?, 'active', ?)`
  ).run(id, name.trim(), role, department.trim(), semester.trim(), contact.trim(), pinHash, now);

  req.session.regenerate(function (err) {
    if (err) return res.status(500).json({ error: "Could not start a session." });
    req.session.userId = id;
    const row = db.prepare("SELECT * FROM users WHERE id = ?").get(id);
    res.status(201).json({ user: publicUser(row) });
  });
});

// POST /api/auth/login  { contact, pin, expectRole }
// expectRole restricts which account types can log in through this form
// (e.g. the student/teacher login vs the staff login) - it is a UX
// convenience only, never a trust boundary: the actual role served back to
// the frontend always comes from the database row, never from the request.
router.post("/login", loginLimiter, function (req, res) {
  const { contact, pin, expectRole } = req.body || {};
  if (!isContact(contact) || typeof pin !== "string" || !pin) {
    return res.status(400).json({ error: "Enter a valid contact number and PIN." });
  }

  const row = db.prepare("SELECT * FROM users WHERE contact = ?").get(contact.trim());
  // Constant-shape response whether or not the account exists, to avoid
  // leaking which contact numbers are registered.
  const genericError = { error: "Incorrect contact number or PIN." };

  if (!row) return res.status(401).json(genericError);

  if (row.locked_until && new Date(row.locked_until) > new Date()) {
    return res.status(423).json({ error: "This account is temporarily locked due to repeated failed logins. Try again later." });
  }
  if (row.status === "disabled") {
    return res.status(403).json({ error: "This account has been disabled. Contact the library." });
  }
  if (expectRole === "staff" && !["admin", "super_admin"].includes(row.role)) {
    return res.status(401).json(genericError);
  }
  if (expectRole && expectRole !== "staff" && row.role !== expectRole) {
    return res.status(401).json(genericError);
  }

  const ok = bcrypt.compareSync(pin, row.pin_hash);
  if (!ok) {
    const attempts = row.failed_attempts + 1;
    let lockedUntil = null;
    if (attempts >= LOCK_THRESHOLD) {
      lockedUntil = new Date(Date.now() + LOCK_MINUTES * 60 * 1000).toISOString();
    }
    db.prepare("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?").run(
      attempts,
      lockedUntil,
      row.id
    );
    return res.status(401).json(genericError);
  }

  db.prepare("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?").run(row.id);

  req.session.regenerate(function (err) {
    if (err) return res.status(500).json({ error: "Could not start a session." });
    req.session.userId = row.id;
    res.json({ user: publicUser(row) });
  });
});

// POST /api/auth/logout
router.post("/logout", function (req, res) {
  req.session.destroy(function () {
    res.clearCookie("connect.sid");
    res.json({ ok: true });
  });
});

// GET /api/auth/me - lets the frontend check "am I logged in, and as who"
// without ever deciding the role itself.
router.get("/me", function (req, res) {
  if (!req.user) return res.status(401).json({ user: null });
  res.json({ user: publicUser(req.user) });
});

module.exports = router;
