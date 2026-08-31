// src/audit.js
const crypto = require("crypto");
const db = require("./db");

function logAudit(adminId, adminName, action, target) {
  db.prepare(
    "INSERT INTO audit_log (id, admin_id, admin_name, action, target, timestamp) VALUES (?, ?, ?, ?, ?, ?)"
  ).run("log_" + crypto.randomUUID(), adminId, adminName, action, target || "", new Date().toISOString());
}

module.exports = { logAudit };
