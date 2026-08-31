// src/routes/borrows.js
const express = require("express");
const crypto = require("crypto");
const db = require("../db");
const { requireAuth, requireRole } = require("../middleware/auth");
const { isId } = require("../validate");

const router = express.Router();

function toPublicBorrow(row) {
  return {
    id: row.id, bookId: row.book_id, bookTitle: row.book_title, bookRef: row.book_ref, cover: row.cover_path,
    borrowedAt: row.borrowed_at, dueAt: row.due_at, returnedAt: row.returned_at,
    receivedById: row.received_by_id, receivedByName: row.received_by_name, status: row.status,
  };
}

// GET /api/borrows/me - the current user's own book record only. This is
// scoped by req.user.id from the session, never by any id in the request,
// so one user can never read another user's borrowing history this way.
router.get("/me", requireAuth, function (req, res) {
  const rows = db
    .prepare(
      `SELECT b.*, bk.title as book_title, bk.book_id as book_ref, bk.cover_path
       FROM borrows b LEFT JOIN books bk ON bk.id = b.book_id
       WHERE b.user_id = ? ORDER BY b.borrowed_at DESC`
    )
    .all(req.user.id);
  res.json({ borrows: rows.map(toPublicBorrow) });
});

// GET /api/borrows/receivers - active admins/super admins, for the
// "who received this book" picker. Only name/role/id are exposed.
router.get("/receivers", requireAuth, function (req, res) {
  const rows = db
    .prepare("SELECT id, name, role FROM users WHERE role IN ('admin','super_admin') AND status = 'active' ORDER BY name")
    .all();
  res.json({ receivers: rows });
});

// POST /api/borrows/:id/return  { receivedById }
// Allowed if you're the borrower yourself (must supply receivedById from
// the picker) or if you're staff (receivedById defaults to yourself).
router.post("/:id/return", requireAuth, function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });

  const doReturn = db.transaction(function () {
    const borrow = db.prepare("SELECT * FROM borrows WHERE id = ?").get(req.params.id);
    if (!borrow) throw { status: 404, message: "Borrow record not found." };
    if (borrow.returned_at) throw { status: 409, message: "This book was already marked returned." };

    const isOwner = borrow.user_id === req.user.id;
    const isStaff = req.user.role === "admin" || req.user.role === "super_admin";
    if (!isOwner && !isStaff) throw { status: 403, message: "You don't have permission to do that." };

    let receivedById = req.body && req.body.receivedById;
    if (!receivedById && isStaff) receivedById = req.user.id;
    if (!receivedById) throw { status: 400, message: "Please choose who received the book." };

    const receiver = db
      .prepare("SELECT * FROM users WHERE id = ? AND role IN ('admin','super_admin') AND status = 'active'")
      .get(receivedById);
    if (!receiver) throw { status: 400, message: "That receiver is not a valid active admin." };

    const book = db.prepare("SELECT * FROM books WHERE id = ?").get(borrow.book_id);
    const returnedAt = new Date().toISOString();

    db.prepare(
      "UPDATE borrows SET returned_at=?, status='Returned', received_by_id=?, received_by_name=? WHERE id=?"
    ).run(returnedAt, receiver.id, receiver.name, borrow.id);

    if (book) {
      db.prepare("UPDATE books SET available_quantity = MIN(quantity, available_quantity + 1) WHERE id = ?").run(book.id);
    }

    const user = db.prepare("SELECT name FROM users WHERE id = ?").get(borrow.user_id);
    db.prepare(
      `INSERT INTO return_log (id, user_id, user_name, book_id, book_title, received_by_id, received_by_name, returned_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      "rl_" + crypto.randomUUID(),
      borrow.user_id,
      user ? user.name : "Unknown user",
      borrow.book_id,
      book ? book.title : "Unknown book",
      receiver.id,
      receiver.name,
      returnedAt,
      returnedAt
    );

    return { bookTitle: book ? book.title : "Book", returnedAt };
  });

  try {
    const result = doReturn();
    res.json({ ok: true, bookTitle: result.bookTitle, returnedAt: result.returnedAt });
  } catch (e) {
    res.status(e.status || 500).json({ error: e.message || "Could not complete the return." });
  }
});

// DELETE /api/borrows/:id - the user may only delete their OWN, already
// returned record. Ownership and returned-status are both checked in the
// WHERE clause, not just in application logic, so there's no window where
// a crafted id for someone else's record could match.
router.delete("/:id", requireAuth, function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });
  const result = db
    .prepare("DELETE FROM borrows WHERE id = ? AND user_id = ? AND returned_at IS NOT NULL")
    .run(req.params.id, req.user.id);
  if (result.changes === 0) {
    return res.status(404).json({ error: "Record not found, not yours, or not yet returned." });
  }
  res.json({ ok: true });
});

// GET /api/borrows/return-log - admin/super_admin, scrollable return history
router.get("/return-log", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  const rows = db.prepare("SELECT * FROM return_log ORDER BY returned_at DESC").all();
  res.json({
    entries: rows.map(function (r) {
      return {
        id: r.id, userName: r.user_name, bookTitle: r.book_title,
        receivedByName: r.received_by_name, returnedAt: r.returned_at,
      };
    }),
  });
});

module.exports = router;
