// src/db.js
// All queries elsewhere in this app go through prepared statements (see the
// repos/ directory pattern used in the routes). Nothing ever concatenates
// user input into SQL strings - that's what makes this immune to SQL
// injection, not input filtering.
const path = require("path");
const fs = require("fs");
const Database = require("better-sqlite3");

const DB_PATH = process.env.DB_PATH || "./data/spark.db";
const dir = path.dirname(DB_PATH);
if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('student','teacher','admin','super_admin')),
  department TEXT DEFAULT '',
  semester TEXT DEFAULT '',
  contact TEXT NOT NULL UNIQUE,
  personal_contact TEXT DEFAULT '',
  pin_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS books (
  id TEXT PRIMARY KEY,
  book_id TEXT NOT NULL,
  title TEXT NOT NULL,
  author TEXT NOT NULL,
  category TEXT DEFAULT '',
  cover_path TEXT DEFAULT '',
  quantity INTEGER NOT NULL DEFAULT 1,
  available_quantity INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS borrows (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  book_id TEXT NOT NULL REFERENCES books(id),
  borrowed_at TEXT NOT NULL,
  due_at TEXT NOT NULL,
  returned_at TEXT,
  received_by_id TEXT REFERENCES users(id),
  received_by_name TEXT,
  status TEXT NOT NULL DEFAULT 'Borrowed'
);

CREATE TABLE IF NOT EXISTS return_log (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  user_name TEXT NOT NULL,
  book_id TEXT NOT NULL,
  book_title TEXT NOT NULL,
  received_by_id TEXT NOT NULL,
  received_by_name TEXT NOT NULL,
  returned_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  description TEXT DEFAULT '',
  date TEXT,
  time TEXT DEFAULT '',
  location TEXT DEFAULT '',
  poster_path TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','published')),
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  description TEXT DEFAULT '',
  coordinator_number TEXT NOT NULL,
  poster_path TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','published')),
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS requests (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('idea','volunteer','donation')),
  user_id TEXT NOT NULL REFERENCES users(id),
  user_name TEXT NOT NULL,
  title TEXT DEFAULT '',
  description TEXT DEFAULT '',
  date TEXT DEFAULT '',
  message TEXT DEFAULT '',
  department TEXT DEFAULT '',
  semester TEXT DEFAULT '',
  contact TEXT DEFAULT '',
  event_id TEXT,
  status TEXT NOT NULL DEFAULT 'Pending',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  club_name TEXT NOT NULL DEFAULT 'Spark Literature Club',
  donation_contact TEXT DEFAULT '',
  max_admins INTEGER NOT NULL DEFAULT 5,
  logo_path TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL,
  admin_name TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT DEFAULT '',
  timestamp TEXT NOT NULL
);
`);

// Seed the single settings row if it doesn't exist yet.
const settingsRow = db.prepare("SELECT id FROM settings WHERE id = 1").get();
if (!settingsRow) {
  db.prepare(
    "INSERT INTO settings (id, club_name, donation_contact, max_admins, logo_path) VALUES (1, ?, ?, ?, ?)"
  ).run("Spark Literature Club", "", 5, "");
}

module.exports = db;
