// src/routes/admins.js
const express = require("express");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const db = require("../db");
const { requireAuth, requireRole } = require("../middleware/auth");
const { logAudit } = require("../audit");
const { isContact, isPin, isNonEmptyString, isId } = require("../validate");

const router = express.Router();

function toPublicUser(row) {
  return {
    id: row.id, name: row.name, role: row.role, department: row.department,
    semester: row.semester, contact: row.contact, personalContact: row.personal_contact,
    status: row.status, createdAt: row.created_at,
  };
}

// GET /api/admins - super_admin only (full detail incl. status/contact)
router.get("/", requireAuth, requireRole("super_admin"), function (req, res) {
  const rows = db.prepare("SELECT * FROM users WHERE role = 'admin' ORDER BY created_at DESC").all();
  res.json({ admins: rows.map(toPublicUser) });
});

// GET /api/admins/count - admin OR super_admin, just the number, for the
// Overview dashboard stat card. No contact info or PINs leak through this.
router.get("/count", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  const row = db.prepare("SELECT COUNT(*) as n FROM users WHERE role = 'admin'").get();
  const settings = db.prepare("SELECT max_admins FROM settings WHERE id = 1").get();
  res.json({ count: row.n, max: settings.max_admins });
});

// POST /api/admins  { name, department, contact, pin } - super_admin only
router.post("/", requireAuth, requireRole("super_admin"), function (req, res) {
  const { name, department, contact, pin } = req.body || {};
  if (!isNonEmptyString(name, 120)) return res.status(400).json({ error: "Name is required." });
  if (!isContact(contact)) return res.status(400).json({ error: "Contact number must be 10 digits." });
  if (!isPin(pin)) return res.status(400).json({ error: "PIN must be 4-8 digits." });

  const settings = db.prepare("SELECT max_admins FROM settings WHERE id = 1").get();
  const count = db.prepare("SELECT COUNT(*) as n FROM users WHERE role = 'admin'").get().n;
  if (count >= settings.max_admins) {
    return res.status(409).json({ error: "Maximum of " + settings.max_admins + " admins reached." });
  }

  const existing = db.prepare("SELECT id FROM users WHERE contact = ?").get(contact.trim());
  if (existing) return res.status(409).json({ error: "An account with this contact number already exists." });

  const id = "u_" + crypto.randomUUID();
  const pinHash = bcrypt.hashSync(pin, 12);
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO users (id, name, role, department, semester, contact, personal_contact, pin_hash, status, created_at)
     VALUES (?, ?, 'admin', ?, '-', ?, '', ?, 'active', ?)`
  ).run(id, name.trim(), (department || "-").trim(), contact.trim(), pinHash, now);

  logAudit(req.user.id, req.user.name, "Admin created", name.trim());
  const row = db.prepare("SELECT * FROM users WHERE id = ?").get(id);
  res.status(201).json({ admin: toPublicUser(row) });
});

// PATCH /api/admins/:id/status  { status } - super_admin only
router.patch("/:id/status", requireAuth, requireRole("super_admin"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });
  const status = req.body && req.body.status;
  if (!["active", "disabled"].includes(status)) return res.status(400).json({ error: "Invalid status." });

  const target = db.prepare("SELECT * FROM users WHERE id = ? AND role = 'admin'").get(req.params.id);
  if (!target) return res.status(404).json({ error: "Admin not found." });

  db.prepare("UPDATE users SET status = ? WHERE id = ?").run(status, target.id);
  logAudit(req.user.id, req.user.name, "Admin " + status, target.name);
  res.json({ ok: true });
});

// DELETE /api/admins/:id - demotes back to student, matching original app
// behavior. super_admin only. A super_admin can never be targeted by this
// route since the WHERE clause only matches role = 'admin'.
router.delete("/:id", requireAuth, requireRole("super_admin"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });
  const target = db.prepare("SELECT * FROM users WHERE id = ? AND role = 'admin'").get(req.params.id);
  if (!target) return res.status(404).json({ error: "Admin not found." });

  db.prepare("UPDATE users SET role = 'student', status = 'active' WHERE id = ?").run(target.id);
  logAudit(req.user.id, req.user.name, "Admin removed", target.name);
  res.json({ ok: true });
});

module.exports = router;
