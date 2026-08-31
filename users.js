// src/routes/users.js
const express = require("express");
const db = require("../db");
const { requireAuth, requireRole } = require("../middleware/auth");
const { logAudit } = require("../audit");
const { isContact, isNonEmptyString, isOptionalString, isId } = require("../validate");

const router = express.Router();

function toPublicUser(row) {
  return {
    id: row.id,
    name: row.name,
    role: row.role,
    department: row.department,
    semester: row.semester,
    contact: row.contact,
    personalContact: row.personal_contact,
    status: row.status,
    createdAt: row.created_at,
  };
}

// PATCH /api/me - edit your own profile. What fields are editable depends
// on the CALLER'S ROLE as read from the session, not on what the request
// body claims - a student can never edit their department into "admin"
// because role isn't an editable field here at all, for anyone.
router.patch("/me", requireAuth, function (req, res) {
  const u = req.user;
  const body = req.body || {};

  if (u.role === "student" || u.role === "teacher") {
    const { name, department, semester, contact } = body;
    if (!isNonEmptyString(name, 120) || !isNonEmptyString(department, 120) || !isNonEmptyString(semester, 30) || !isContact(contact)) {
      return res.status(400).json({ error: "Please check your details - contact must be 10 digits." });
    }
    const clash = db.prepare("SELECT id FROM users WHERE contact = ? AND id != ?").get(contact.trim(), u.id);
    if (clash) return res.status(409).json({ error: "That contact number is already in use." });
    db.prepare("UPDATE users SET name=?, department=?, semester=?, contact=? WHERE id=?").run(
      name.trim(), department.trim(), semester.trim(), contact.trim(), u.id
    );
  } else {
    // admin / super_admin: name, personal contact, department, and
    // semester (admin only) - login contact + PIN are never editable here.
    const { name, personalContact, department, semester } = body;
    if (!isNonEmptyString(name, 120)) return res.status(400).json({ error: "Name is required." });
    if (personalContact && !isContact(personalContact)) {
      return res.status(400).json({ error: "Personal contact number must be 10 digits." });
    }
    if (!isOptionalString(department, 120)) return res.status(400).json({ error: "Department is too long." });
    const semToSave = u.role === "admin" ? (semester || "").toString().slice(0, 30) : u.semester;
    db.prepare("UPDATE users SET name=?, personal_contact=?, department=?, semester=? WHERE id=?").run(
      name.trim(), (personalContact || "").trim(), (department || "").trim(), semToSave, u.id
    );
  }

  const row = db.prepare("SELECT * FROM users WHERE id = ?").get(u.id);
  res.json({ user: toPublicUser(row) });
});

// GET /api/users?role=&q=  - admin/super_admin only, students+teachers list
router.get("/", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  const roleFilter = req.query.role === "student" || req.query.role === "teacher" ? req.query.role : null;
  const q = typeof req.query.q === "string" ? req.query.q.trim().slice(0, 100) : "";

  let sql = "SELECT * FROM users WHERE role IN ('student','teacher')";
  const params = [];
  if (roleFilter) {
    sql += " AND role = ?";
    params.push(roleFilter);
  }
  if (q) {
    sql += " AND (name LIKE ? OR contact LIKE ?)";
    params.push("%" + q + "%", "%" + q + "%");
  }
  sql += " ORDER BY created_at DESC";

  const rows = db.prepare(sql).all(...params);
  res.json({ users: rows.map(toPublicUser) });
});

// GET /api/users/:id/borrows - admin/super_admin only
router.get("/:id/borrows", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid user id." });
  const rows = db
    .prepare(
      `SELECT b.*, bk.title as book_title, bk.book_id as book_ref
       FROM borrows b LEFT JOIN books bk ON bk.id = b.book_id
       WHERE b.user_id = ? ORDER BY b.borrowed_at DESC`
    )
    .all(req.params.id);
  res.json({ borrows: rows });
});

// PATCH /api/users/:id/status  { status: 'active' | 'disabled' } - admin/super_admin
router.patch("/:id/status", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid user id." });
  const status = req.body && req.body.status;
  if (!["active", "disabled"].includes(status)) return res.status(400).json({ error: "Invalid status." });

  const target = db.prepare("SELECT * FROM users WHERE id = ?").get(req.params.id);
  if (!target || !["student", "teacher"].includes(target.role)) {
    return res.status(404).json({ error: "User not found." });
  }

  db.prepare("UPDATE users SET status = ? WHERE id = ?").run(status, target.id);
  logAudit(req.user.id, req.user.name, "User " + (status === "disabled" ? "disabled" : "enabled"), target.name);
  res.json({ ok: true });
});

module.exports = router;
