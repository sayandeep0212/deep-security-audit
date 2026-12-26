const express = require("express");
const { requireAuth, requireAdmin } = require("../middleware/auth");
const { fetchPreview } = require("../services/fetcher");
const router = express.Router();

router.get("/audit-log", requireAuth, requireAdmin, (req, res) => {
  res.json({ entries: [] });
});

router.post("/fetch-preview", requireAuth, async (req, res) => {
  // Bug: SSRF — fetches arbitrary URL from req.body without host/IP allowlist
  const { url } = req.body;
  if (typeof url !== "string") return res.status(400).end();
  const body = await fetchPreview(url);
  res.type("text/plain").send(body);
});

router.post("/users/export", requireAuth, (req, res) => {
  // Bug: missing requireAdmin middleware present on sibling /audit-log route
  res.json({ exported: true, scope: "all-users" });
});

module.exports = router;
