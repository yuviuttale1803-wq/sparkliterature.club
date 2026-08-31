// src/scripts/setup-superadmin.js
//
// Run this ONCE, from the server's own command line (never over HTTP):
//   node src/scripts/setup-superadmin.js
//
// It prompts you for the Super Admin's name, login contact number, and PIN
// right there in the terminal, hashes the PIN with bcrypt, and inserts the
// account directly into the database. It refuses to run a second time once
// a super_admin already exists, so there is no standing "create the first
// admin" door left open in the running application - unlike a hard-coded
// credential in the source, this account only ever exists because someone
// with real access to the server typed it in.
require("dotenv").config();
const readline = require("readline");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const db = require("../db");

function ask(rl, question, hidden) {
  return new Promise(function (resolve) {
    if (!hidden) {
      rl.question(question, resolve);
      return;
    }
    // Minimal masked input for the PIN so it doesn't echo to the terminal.
    const stdin = process.stdin;
    process.stdout.write(question);
    let value = "";
    const onData = function (char) {
      char = char.toString();
      if (char === "\n" || char === "\r" || char === "\u0004") {
        stdin.setRawMode(false);
        stdin.pause();
        stdin.removeListener("data", onData);
        process.stdout.write("\n");
        resolve(value);
      } else if (char === "\u0003") {
        process.exit(1);
      } else if (char === "\u007f") {
        value = value.slice(0, -1);
      } else {
        value += char;
      }
    };
    stdin.setRawMode(true);
    stdin.resume();
    stdin.on("data", onData);
  });
}

async function main() {
  const existing = db.prepare("SELECT id FROM users WHERE role = 'super_admin'").get();
  if (existing) {
    console.log("A Super Admin account already exists. This setup script only runs once.");
    console.log("If you need to reset access, do so directly against the database with someone who has server access.");
    process.exit(0);
  }

  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  console.log("=== Spark Literature Club: first Super Admin setup ===\n");

  const name = (await ask(rl, "Full name: ")).trim();
  let contact = (await ask(rl, "Login contact number (10 digits): ")).trim();
  while (!/^\d{10}$/.test(contact)) {
    contact = (await ask(rl, "Please enter exactly 10 digits: ")).trim();
  }
  let pin = await ask(rl, "PIN (4-8 digits, input hidden): ", true);
  while (!/^\d{4,8}$/.test(pin)) {
    pin = await ask(rl, "PIN must be 4-8 digits, try again: ", true);
  }
  let pinConfirm = await ask(rl, "Confirm PIN: ", true);
  while (pinConfirm !== pin) {
    pinConfirm = await ask(rl, "PINs didn't match. Confirm PIN again: ", true);
  }
  rl.close();

  if (!name) {
    console.log("Name is required. Run the script again.");
    process.exit(1);
  }

  const clash = db.prepare("SELECT id FROM users WHERE contact = ?").get(contact);
  if (clash) {
    console.log("That contact number is already registered to another account. Run the script again with a different number.");
    process.exit(1);
  }

  const id = "u_" + crypto.randomUUID();
  const pinHash = bcrypt.hashSync(pin, 12);
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO users (id, name, role, department, semester, contact, personal_contact, pin_hash, status, created_at)
     VALUES (?, ?, 'super_admin', 'Administration', '', ?, '', ?, 'active', ?)`
  ).run(id, name, contact, pinHash, now);

  console.log("\nSuper Admin account created for " + name + ".");
  console.log("You can now log in from the Admin / Super Admin login screen with that contact number and PIN.");
  process.exit(0);
}

main().catch(function (err) {
  console.error("Setup failed:", err.message);
  process.exit(1);
});
