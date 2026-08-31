// src/validate.js
// Centralized, deliberately strict validators. Every route that accepts
// user input calls these before touching the database - this is the
// backend input validation the frontend can never be trusted to do alone.

function isContact(v) {
  return typeof v === "string" && /^\d{10}$/.test(v.trim());
}
function isPin(v) {
  return typeof v === "string" && /^\d{4,8}$/.test(v.trim());
}
function isNonEmptyString(v, maxLen) {
  return typeof v === "string" && v.trim().length > 0 && v.trim().length <= (maxLen || 300);
}
function isOptionalString(v, maxLen) {
  return v === undefined || v === null || (typeof v === "string" && v.length <= (maxLen || 300));
}
function isRole(v) {
  return ["student", "teacher"].includes(v);
}
function isDateStr(v) {
  return typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v);
}
function isId(v) {
  // IDs are always server-generated UUIDs/random strings - reject anything
  // that doesn't look like one before it ever reaches a query.
  return typeof v === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(v);
}

// Basic HTML-escaping for any free text that might get rendered as HTML by
// a client. Belt-and-braces alongside the frontend's own escaping - stored
// XSS is stopped at the point data is written, not just where it's shown.
function escapeHtml(str) {
  if (typeof str !== "string") return str;
  return str.replace(/[&<>"']/g, function (c) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
  });
}

module.exports = {
  isContact,
  isPin,
  isNonEmptyString,
  isOptionalString,
  isRole,
  isDateStr,
  isId,
  escapeHtml,
};
