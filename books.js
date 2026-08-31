// src/routes/books.js
const express = require("express");
const crypto = require("crypto");
const db = require("../db");
const { requireAuth, requireRole } = require("../middleware/auth");
const { logAudit } = require("../audit");
const { upload, persistUploadedImage } = require("../middleware/upload");
const { isNonEmptyString, isId } = require("../validate");

const router = express.Router();

function toPublicBook(row) {
  return {
    id: row.id, bookId: row.book_id, title: row.title, author: row.author,
    category: row.category, cover: row.cover_path, quantity: row.quantity,
    availableQuantity: row.available_quantity, createdAt: row.created_at,
  };
}

// GET /api/books - any authenticated user
router.get("/", requireAuth, function (req, res) {
  const rows = db.prepare("SELECT * FROM books ORDER BY created_at DESC").all();
  res.json({ books: rows.map(toPublicBook) });
});

// POST /api/books - admin/super_admin, multipart form with optional "cover" file
router.post("/", requireAuth, requireRole("admin", "super_admin"), upload.single("cover"), function (req, res) {
  const { bookId, title, author, category, quantity } = req.body || {};
  if (!isNonEmptyString(bookId, 60) || !isNonEmptyString(title, 200) || !isNonEmptyString(author, 200)) {
    return res.status(400).json({ error: "Book ID, title, and author are required." });
  }
  const qty = Math.max(1, parseInt(quantity, 10) || 1);

  let coverPath = "";
  try {
    if (req.file) coverPath = persistUploadedImage(req.file);
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }

  const id = "bk_" + crypto.randomUUID();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO books (id, book_id, title, author, category, cover_path, quantity, available_quantity, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(id, bookId.trim(), title.trim(), author.trim(), (category || "").trim(), coverPath, qty, qty, now);

  logAudit(req.user.id, req.user.name, "Book added", title.trim());
  const row = db.prepare("SELECT * FROM books WHERE id = ?").get(id);
  res.status(201).json({ book: toPublicBook(row) });
});

// PATCH /api/books/:id - admin/super_admin, multipart optional "cover"
router.patch("/:id", requireAuth, requireRole("admin", "super_admin"), upload.single("cover"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });
  const existing = db.prepare("SELECT * FROM books WHERE id = ?").get(req.params.id);
  if (!existing) return res.status(404).json({ error: "Book not found." });

  const { bookId, title, author, category, quantity } = req.body || {};
  if (!isNonEmptyString(bookId, 60) || !isNonEmptyString(title, 200) || !isNonEmptyString(author, 200)) {
    return res.status(400).json({ error: "Book ID, title, and author are required." });
  }
  const newQty = Math.max(1, parseInt(quantity, 10) || existing.quantity);
  const diff = newQty - existing.quantity;
  const newAvailable = Math.max(0, Math.min(newQty, existing.available_quantity + diff));

  let coverPath = existing.cover_path;
  try {
    if (req.file) coverPath = persistUploadedImage(req.file);
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }

  db.prepare(
    `UPDATE books SET book_id=?, title=?, author=?, category=?, cover_path=?, quantity=?, available_quantity=? WHERE id=?`
  ).run(bookId.trim(), title.trim(), author.trim(), (category || "").trim(), coverPath, newQty, newAvailable, existing.id);

  logAudit(req.user.id, req.user.name, "Book edited", title.trim());
  const row = db.prepare("SELECT * FROM books WHERE id = ?").get(existing.id);
  res.json({ book: toPublicBook(row) });
});

// DELETE /api/books/:id - admin/super_admin (archive/remove)
router.delete("/:id", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });
  const existing = db.prepare("SELECT * FROM books WHERE id = ?").get(req.params.id);
  if (!existing) return res.status(404).json({ error: "Book not found." });
  db.prepare("DELETE FROM books WHERE id = ?").run(existing.id);
  logAudit(req.user.id, req.user.name, "Book archived", existing.title);
  res.json({ ok: true });
});

// POST /api/books/:id/borrow - student/teacher. Wrapped in a DB transaction
// so two simultaneous requests for the last copy can't both succeed - the
// UPDATE...WHERE available_quantity > 0 only affects a row if a copy is
// still free, and its changes count tells us whether we won the race.
router.post("/:id/borrow", requireAuth, requireRole("student", "teacher"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });

  const doBorrow = db.transaction(function () {
    const book = db.prepare("SELECT * FROM books WHERE id = ?").get(req.params.id);
    if (!book) throw { status: 404, message: "Book not found." };

    const already = db
      .prepare("SELECT id FROM borrows WHERE book_id = ? AND user_id = ? AND returned_at IS NULL")
      .get(book.id, req.user.id);
    if (already) throw { status: 409, message: "You already have this book borrowed." };

    const result = db
      .prepare("UPDATE books SET available_quantity = available_quantity - 1 WHERE id = ? AND available_quantity > 0")
      .run(book.id);
    if (result.changes === 0) {
      throw { status: 409, message: "Unable to borrow - no copies available right now." };
    }

    const id = "br_" + crypto.randomUUID();
    const now = new Date().toISOString();
    const due = new Date(Date.now() + 15 * 24 * 60 * 60 * 1000).toISOString();
    db.prepare(
      `INSERT INTO borrows (id, user_id, book_id, borrowed_at, due_at, returned_at, status)
       VALUES (?, ?, ?, ?, ?, NULL, 'Borrowed')`
    ).run(id, req.user.id, book.id, now, due);

    return { id, dueAt: due };
  });

  try {
    const result = doBorrow();
    res.status(201).json({ borrowId: result.id, dueAt: result.dueAt });
  } catch (e) {
    const status = e.status || 500;
    res.status(status).json({ error: e.message || "Could not complete the borrow." });
  }
});

// POST /api/books/:id/mark-returned - admin/super_admin. Finds the active
// borrow for this book server-side and completes it, with the acting admin
// as the receiver. This lets the Books management tab offer "Mark
// Returned" without ever exposing raw borrow-record ids to the client.
router.post("/:id/mark-returned", requireAuth, requireRole("admin", "super_admin"), function (req, res) {
  if (!isId(req.params.id)) return res.status(400).json({ error: "Invalid id." });
  const crypto2 = require("crypto");

  const doReturn = db.transaction(function () {
    const book = db.prepare("SELECT * FROM books WHERE id = ?").get(req.params.id);
    if (!book) throw { status: 404, message: "Book not found." };

    const borrow = db
      .prepare("SELECT * FROM borrows WHERE book_id = ? AND returned_at IS NULL ORDER BY borrowed_at ASC LIMIT 1")
      .get(book.id);
    if (!borrow) throw { status: 409, message: "No active borrow found for this book." };

    const returnedAt = new Date().toISOString();
    db.prepare(
      "UPDATE borrows SET returned_at=?, status='Returned', received_by_id=?, received_by_name=? WHERE id=?"
    ).run(returnedAt, req.user.id, req.user.name, borrow.id);
    db.prepare("UPDATE books SET available_quantity = MIN(quantity, available_quantity + 1) WHERE id = ?").run(book.id);

    const user = db.prepare("SELECT name FROM users WHERE id = ?").get(borrow.user_id);
    db.prepare(
      `INSERT INTO return_log (id, user_id, user_name, book_id, book_title, received_by_id, received_by_name, returned_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      "rl_" + crypto2.randomUUID(), borrow.user_id, user ? user.name : "Unknown user",
      book.id, book.title, req.user.id, req.user.name, returnedAt, returnedAt
    );
    return book.title;
  });

  try {
    const title = doReturn();
    logAudit(req.user.id, req.user.name, "Book returned", title);
    res.json({ ok: true });
  } catch (e) {
    res.status(e.status || 500).json({ error: e.message || "Could not complete the return." });
  }
});

module.exports = router;
