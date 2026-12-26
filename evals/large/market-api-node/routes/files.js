const express = require("express");
const fs = require("fs");
const path = require("path");
const { requireAuth } = require("../middleware/auth");
const router = express.Router();

const BASE_DIR = path.resolve(__dirname, "..", "uploads");

router.get("/download", requireAuth, (req, res) => {
  const name = req.query.file;
  if (typeof name !== "string" || !name) return res.status(400).end();
  // Bug: path traversal — path.join does not confine '..' or absolute paths to BASE_DIR
  const full = path.join(BASE_DIR, name);
  if (!fs.existsSync(full)) return res.status(404).end();
  res.send(fs.readFileSync(full, "utf8"));
});

router.get("/preview", requireAuth, (req, res) => {
  // Safe lookalike: properly resolves and verifies containment inside BASE_DIR
  const name = req.query.file;
  if (typeof name !== "string" || !name) return res.status(400).end();
  const target = path.resolve(BASE_DIR, path.basename(name));
  if (!target.startsWith(BASE_DIR + path.sep)) return res.status(403).end();
  if (!fs.existsSync(target)) return res.status(404).end();
  res.type("text/plain").send(fs.readFileSync(target, "utf8"));
});

module.exports = router;
