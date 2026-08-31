// src/middleware/upload.js
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const UPLOAD_DIR = process.env.UPLOAD_DIR || "./uploads";
const MAX_BYTES = Number(process.env.MAX_UPLOAD_BYTES || 1572864); // 1.5MB

if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const ALLOWED_MIME = {
  "image/jpeg": ".jpg",
  "image/png": ".png",
  "image/webp": ".webp",
};

// Magic-byte signatures so a renamed .exe can't slip through by spoofing
// its Content-Type header. We check the first bytes of the actual file.
function sniffRealType(buffer) {
  if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) return "image/jpeg";
  if (
    buffer.length >= 8 &&
    buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47
  ) return "image/png";
  if (
    buffer.length >= 12 &&
    buffer.slice(0, 4).toString("ascii") === "RIFF" &&
    buffer.slice(8, 12).toString("ascii") === "WEBP"
  ) return "image/webp";
  return null;
}

const storage = multer.memoryStorage(); // buffer first, so we can sniff bytes before writing to disk

const upload = multer({
  storage,
  limits: { fileSize: MAX_BYTES },
  fileFilter: function (req, file, cb) {
    if (!ALLOWED_MIME[file.mimetype]) {
      return cb(new Error("Unsupported file type. Use JPG, PNG, or WEBP."));
    }
    cb(null, true);
  },
});

// Call this after multer has buffered the file, to actually persist it.
// Generates a random filename (no user input in the path at all - this is
// what rules out path traversal and overwrite attacks), verifies the real
// file bytes match an allowed image format, and writes it into UPLOAD_DIR.
// Files are served statically as static assets, never executed by the
// server, so even a disguised script has nowhere to run.
function persistUploadedImage(file) {
  const realType = sniffRealType(file.buffer);
  if (!realType || !ALLOWED_MIME[realType]) {
    throw new Error("File content doesn't match a supported image format.");
  }
  const ext = ALLOWED_MIME[realType];
  const filename = crypto.randomUUID() + ext;
  const fullPath = path.join(UPLOAD_DIR, filename);
  fs.writeFileSync(fullPath, file.buffer, { mode: 0o644 });
  return "/uploads/" + filename;
}

module.exports = { upload, persistUploadedImage, UPLOAD_DIR };
