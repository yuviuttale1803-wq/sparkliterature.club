// src/routes/requests.js
const express = require("express");
const crypto = require("crypto");
const db = require("../db");
const { requireAuth, requireRole } = require("../middleware/auth");
const { logAudit } = require("../audit");
const { isNonEmptyString, isOptionalString, isId } = require("../validate");

const router = express.Router();

function toPublic(row) {
  return {
    id: row.id, kind: row.kind, userId: row.user_id, userName: row.user_name,
    title: row.title, description: row.description, date: row.date, message: row.message,
    department: row.department, semester: row.semester, contact: row.contact,
    eventId: row.event_id, status: row.status, createdAt: row.created_at,
  };
}

// GET /api/requests?kind=idea|volunteer - admin/super_admin
router.get("/", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  const kind = req.query.kind;
  if (!["idea", "volunteer", "donation"].includes(kind)) {
    return res.status(400).json({ error: "kind must be idea, volunteer, or donation." });
  }
  const rows = db.prepare("SELECT * FROM requests WHERE kind = ? ORDER BY created_at DESC").all(kind);
  res.json({ requests: rows.map(toPublic) });
});

// POST /api/requests/ideas - student/teacher
router.post("/ideas", requireAuth, requireRole("student", "teacher"), function (req, res) {
  const { title, description, date, message } = req.body || {};
  if (!isNonEmptyString(title, 200) || !isNonEmptyString(description, 1000)) {
    return res.status(400).json({ error: "Please add a title and description." });
  }
  const id = "idea_" + crypto.randomUUID();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO requests (id, kind, user_id, user_name, title, description, date, message, status, created_at)
     VALUES (?, 'idea', ?, ?, ?, ?, ?, ?, 'Pending', ?)`
  ).run(id, req.user.id, req.user.name, title.trim(), description.trim(), date || "", (message || "").trim(), now);
  res.status(201).json({ request: toPublic(db.prepare("SELECT * FROM requests WHERE id = ?").get(id)) });
});

// POST /api/requests/volunteers - student/teacher
router.post("/volunteers", requireAuth, requireRole("student", "teacher"), function (req, res) {
  const { department, semester, contact, eventId, message } = req.body || {};
  if (!isId(eventId)) return res.status(400).json({ error: "Please select an event." });
  const event = db.prepare("SELECT id FROM events WHERE id = ?").get(eventId);
  if (!event) return res.status(400).json({ error: "That event no longer exists." });
  if (!isOptionalString(department, 120) || !isOptionalString(semester, 30) || !isOptionalString(contact, 20)) {
    return res.status(400).json({ error: "Please check your details." });
  }

  const id = "vol_" + crypto.randomUUID();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO requests (id, kind, user_id, user_name, department, semester, contact, event_id, message, status, created_at)
     VALUES (?, 'volunteer', ?, ?, ?, ?, ?, ?, ?, 'Pending', ?)`
  ).run(id, req.user.id, req.user.name, (department || "").trim(), (semester || "").trim(), (contact || "").trim(), eventId, (message || "").trim(), now);
  res.status(201).json({ request: toPublic(db.prepare("SELECT * FROM requests WHERE id = ?").get(id)) });
});

// PATCH /api/requests/:id/status  { status: Approved|Rejected|Completed } - admin/super_admin
router.patch("/:id/status", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });
  const status = req.body && req.body.status;
  if (!["Approved", "Rejected", "Completed"].includes(status)) {
    return res.status(400).json({ error: "Invalid status." });
  }
  const existing = db.prepare("SELECT * FROM requests WHERE id = ?").get(req.params.id);
  if (!existing) return res.status(404).json({ error: "Request not found." });

  db.prepare("UPDATE requests SET status = ? WHERE id = ?").run(status, existing.id);
  logAudit(req.user.id, req.user.name, existing.kind + " " + status.toLowerCase(), existing.title || existing.user_name);
  res.json({ ok: true });
});

module.exports = router;
