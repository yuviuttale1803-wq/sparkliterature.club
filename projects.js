// src/routes/projects.js
const express = require("express");
const crypto = require("crypto");
const db = require("../db");
const { requireAuth, requireRole } = require("../middleware/auth");
const { logAudit } = require("../audit");
const { upload, persistUploadedImage } = require("../middleware/upload");
const { isNonEmptyString, isContact, isId } = require("../validate");

const router = express.Router();

function toPublic(row) {
  return {
    id: row.id, title: row.title, description: row.description,
    coordinatorNumber: row.coordinator_number, poster: row.poster_path,
    status: row.status, createdAt: row.created_at,
  };
}

router.get("/", requireAuth, function (req, res) {
  const rows = db.prepare("SELECT * FROM projects ORDER BY created_at DESC").all();
  res.json({ projects: rows.map(toPublic) });
});

router.post("/", requireAuth, requireRole("admin", "super_admin"), upload.single("poster"), function (req, res) {
  const { title, description, coordinatorNumber } = req.body || {};
  if (!isNonEmptyString(title, 200)) return res.status(400).json({ error: "Title is required." });
  if (!isContact(coordinatorNumber)) return res.status(400).json({ error: "Coordinator number must be 10 digits." });

  let posterPath = "";
  try {
    if (req.file) posterPath = persistUploadedImage(req.file);
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }

  const id = "pj_" + crypto.randomUUID();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO projects (id, title, description, coordinator_number, poster_path, status, created_at)
     VALUES (?, ?, ?, ?, ?, 'draft', ?)`
  ).run(id, title.trim(), (description || "").trim(), coordinatorNumber.trim(), posterPath, now);

  logAudit(req.user.id, req.user.name, "Project created", title.trim());
  res.status(201).json({ project: toPublic(db.prepare("SELECT * FROM projects WHERE id = ?").get(id)) });
});

router.patch("/:id", requireAuth, requireRole("admin", "super_admin"), upload.single("poster"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });
  const existing = db.prepare("SELECT * FROM projects WHERE id = ?").get(req.params.id);
  if (!existing) return res.status(404).json({ error: "Project not found." });

  const { title, description, coordinatorNumber } = req.body || {};
  if (!isNonEmptyString(title, 200)) return res.status(400).json({ error: "Title is required." });
  if (!isContact(coordinatorNumber)) return res.status(400).json({ error: "Coordinator number must be 10 digits." });

  let posterPath = existing.poster_path;
  try {
    if (req.file) posterPath = persistUploadedImage(req.file);
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }

  db.prepare(
    "UPDATE projects SET title=?, description=?, coordinator_number=?, poster_path=? WHERE id=?"
  ).run(title.trim(), (description || "").trim(), coordinatorNumber.trim(), posterPath, existing.id);

  logAudit(req.user.id, req.user.name, "Project edited", title.trim());
  res.json({ project: toPublic(db.prepare("SELECT * FROM projects WHERE id = ?").get(existing.id)) });
});

router.delete("/:id", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });
  const existing = db.prepare("SELECT * FROM projects WHERE id = ?").get(req.params.id);
  if (!existing) return res.status(404).json({ error: "Project not found." });
  db.prepare("DELETE FROM projects WHERE id = ?").run(existing.id);
  logAudit(req.user.id, req.user.name, "Project deleted", existing.title);
  res.json({ ok: true });
});

router.patch("/:id/publish", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });
  const existing = db.prepare("SELECT * FROM projects WHERE id = ?").get(req.params.id);
  if (!existing) return res.status(404).json({ error: "Project not found." });
  const next = existing.status === "published" ? "draft" : "published";
  db.prepare("UPDATE projects SET status = ? WHERE id = ?").run(next, existing.id);
  res.json({ status: next });
});

module.exports = router;
