// src/routes/settings.js
const express = require("express");
const db = require("../db");
const { requireAuth, requireRole } = require("../middleware/auth");
const { logAudit } = require("../audit");
const { isNonEmptyString } = require("../validate");

const router = express.Router();

function toPublic(row) {
  return {
    clubName: row.club_name, donationContact: row.donation_contact,
    maxAdmins: row.max_admins, logo: row.logo_path,
  };
}

router.get("/", requireAuth, function (req, res) {
  const row = db.prepare("SELECT * FROM settings WHERE id = 1").get();
  res.json({ settings: toPublic(row) });
});

// PATCH /api/settings - super_admin only. maxAdmins is intentionally
// ignored even if sent, matching the original app's "fixed by business
// rule" behavior - it can only be changed by editing the database directly.
router.patch("/", requireAuth, requireRole("super_admin"), function (req, res) {
  const { clubName, donationContact } = req.body || {};
  if (!isNonEmptyString(clubName, 120)) return res.status(400).json({ error: "Club name is required." });

  db.prepare("UPDATE settings SET club_name = ?, donation_contact = ? WHERE id = 1").run(
    clubName.trim(), (donationContact || "").trim()
  );
  logAudit(req.user.id, req.user.name, "Settings updated", clubName.trim());
  const row = db.prepare("SELECT * FROM settings WHERE id = 1").get();
  res.json({ settings: toPublic(row) });
});

module.exports = router;
