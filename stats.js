// src/routes/stats.js
const express = require("express");
const db = require("../db");
const { requireAuth, requireRole } = require("../middleware/auth");

const router = express.Router();

router.get("/overview", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  const now = new Date().toISOString();
  const count = function (sql, ...params) {
    return db.prepare(sql).get(...params).n;
  };

  res.json({
    totalUsers: count("SELECT COUNT(*) as n FROM users WHERE role IN ('student','teacher')"),
    students: count("SELECT COUNT(*) as n FROM users WHERE role = 'student'"),
    teachers: count("SELECT COUNT(*) as n FROM users WHERE role = 'teacher'"),
    admins: count("SELECT COUNT(*) as n FROM users WHERE role = 'admin'"),
    totalBooks: db.prepare("SELECT COALESCE(SUM(quantity),0) as n FROM books").get().n,
    availableBooks: db.prepare("SELECT COALESCE(SUM(available_quantity),0) as n FROM books").get().n,
    borrowed: count("SELECT COUNT(*) as n FROM borrows WHERE returned_at IS NULL"),
    overdue: count("SELECT COUNT(*) as n FROM borrows WHERE returned_at IS NULL AND due_at < ?", now),
    upcomingEvents: count("SELECT COUNT(*) as n FROM events WHERE status = 'published' AND date >= ?", now.slice(0, 10)),
    pendingIdeas: count("SELECT COUNT(*) as n FROM requests WHERE kind = 'idea' AND status = 'Pending'"),
    pendingVolunteers: count("SELECT COUNT(*) as n FROM requests WHERE kind = 'volunteer' AND status = 'Pending'"),
    pendingDonations: count("SELECT COUNT(*) as n FROM requests WHERE kind = 'donation' AND status = 'Pending'"),
  });
});

module.exports = router;
