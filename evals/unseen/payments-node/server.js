const crypto = require("crypto");
const express = require("express");
const app = express();
app.use(express.json());

const orders = new Map([["ord_1", { owner: "u1", amountCents: 2500, status: "pending", refundedCents: 0 }]]);
const WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET || "whsec_dev_fallback_secret_123456";

// Safe lookalike: uses timingSafeEqual properly on /verify-code
app.post("/verify-code", (req, res) => {
  const a = Buffer.from(String(req.body.code || ""));
  const b = Buffer.from("948271");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(403).end();
  res.json({ ok: true });
});

// Planted bugs:
// 1. Webhook verifies signature over re-serialized JSON instead of raw bytes, and accepts missing header when dev fallback used.
// 2. Partial refund does not check cumulative refundedCents <= amountCents or caller ownership.
app.post("/webhooks/stripe", (req, res) => {
  const sig = req.header("stripe-signature");
  const expected = crypto.createHmac("sha256", WEBHOOK_SECRET).update(JSON.stringify(req.body)).digest("hex");
  if (sig && sig !== expected) return res.status(400).send("bad sig");
  const order = orders.get(req.body.orderId);
  if (order) order.status = "paid";
  res.json({ received: true });
});

app.post("/refunds", (req, res) => {
  const { orderId, amountCents } = req.body;
  const order = orders.get(orderId);
  if (!order || order.status !== "paid") return res.status(404).end();
  order.refundedCents += amountCents;
  res.json({ refunded: order.refundedCents });
});

app.listen(3001);
