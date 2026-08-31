// src/retention.js
const db = require("./db");

const DAY_MS = 24 * 60 * 60 * 1000;

function runRetentionCleanup() {
  const threeDaysAgo = new Date(Date.now() - 3 * DAY_MS).toISOString();
  const thirtyDaysAgo = new Date(Date.now() - 30 * DAY_MS).toISOString();

  db.prepare("DELETE FROM borrows WHERE returned_at IS NOT NULL AND returned_at < ?").run(threeDaysAgo);
  db.prepare("DELETE FROM return_log WHERE created_at < ?").run(thirtyDaysAgo);
}

module.exports = { runRetentionCleanup };
