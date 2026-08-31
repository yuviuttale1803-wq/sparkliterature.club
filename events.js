// src/routes/events.js
const express = require("express");
const crypto = require("crypto");
const db = require("../db");
const { requireAuth, requireRole } = require("../middleware/auth");
const { logAudit } = require("../audit");
const { upload, persistUploadedImage } = require("../middleware/upload");
const { isNonEmptyString, isDateStr, isId } = require("../validate");

const router = express.Router();

function toPublic(row) {
  return {
    id: row.id, title: row.title, description: row.description, date: row.date,
    time: row.time, location: row.location, poster: row.poster_path,
    status: row.status, createdAt: row.created_at,
  };
}

router.get("/", requireAuth, function (req, res) {
  const rows = db.prepare("SELECT * FROM events ORDER BY created_at DESC").all();
  res.json({ events: rows.map(toPublic) });
});

router.post("/", requireAuth, requireRole("admin", "super_admin"), upload.single("poster"), function (req, res) {
  const { title, description, date, time, location } = req.body || {};
  if (!isNonEmptyString(title, 200)) return res.status(400).json({ error: "Title is required." });
  if (date && !isDateStr(date)) return res.status(400).json({ error: "Invalid date." });

  let posterPath = "";
  try {
    if (req.file) posterPath = persistUploadedImage(req.file);
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }

  const id = "ev_" + crypto.randomUUID();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO events (id, title, description, date, time, location, poster_path, status, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'draft', ?)`
  ).run(id, title.trim(), (description || "").trim(), date || "", (time || "").trim(), (location || "").trim(), posterPath, now);

  logAudit(req.user.id, req.user.name, "Event created", title.trim());
  res.status(201).json({ event: toPublic(db.prepare("SELECT * FROM events WHERE id = ?").get(id)) });
});

router.patch("/:id", requireAuth, requireRole("admin", "super_admin"), upload.single("poster"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });
  const existing = db.prepare("SELECT * FROM events WHERE id = ?").get(req.params.id);
  if (!existing) return res.status(404).json({ error: "Event not found." });

  const { title, description, date, time, location } = req.body || {};
  if (!isNonEmptyString(title, 200)) return res.status(400).json({ error: "Title is required." });
  if (date && !isDateStr(date)) return res.status(400).json({ error: "Invalid date." });

  let posterPath = existing.poster_path;
  try {
    if (req.file) posterPath = persistUploadedImage(req.file);
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }

  db.prepare(
    "UPDATE events SET title=?, description=?, date=?, time=?, location=?, poster_path=? WHERE id=?"
  ).run(title.trim(), (description || "").trim(), date || "", (time || "").trim(), (location || "").trim(), posterPath, existing.id);

  logAudit(req.user.id, req.user.name, "Event edited", title.trim());
  res.json({ event: toPublic(db.prepare("SELECT * FROM events WHERE id = ?").get(existing.id)) });
});

router.delete("/:id", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });
  const existing = db.prepare("SELECT * FROM events WHERE id = ?").get(req.params.id);
  if (!existing) return res.status(404).json({ error: "Event not found." });
  db.prepare("DELETE FROM events WHERE id = ?").run(existing.id);
  logAudit(req.user.id, req.user.name, "Event deleted", existing.title);
  res.json({ ok: true });
});

router.patch("/:id/publish", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });
  const existing = db.prepare("SELECT * FROM events WHERE id = ?").get(req.params.id);
  if (!existing) return res.status(404).json({ error: "Event not found." });
  const next = existing.status === "published" ? "draft" : "published";
  db.prepare("UPDATE events SET status = ? WHERE id = ?").run(next, existing.id);
  res.json({ status: next });
});

module.exports = router;
