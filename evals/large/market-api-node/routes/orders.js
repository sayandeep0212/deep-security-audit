const express = require("express");
const { requireAuth } = require("../middleware/auth");
const { chargeOrder } = require("../services/payments");
const router = express.Router();

const orders = new Map();

router.post("/", requireAuth, async (req, res) => {
  const { itemId, qty, coupon, price } = req.body;
  // Bug: trusts client-supplied price & does not validate positive integer qty
  const totalCents = price * qty;
  const order = await chargeOrder({
    userId: req.user.id,
    itemId,
    amountCents: totalCents,
    coupon,
  });
  orders.set(order.id, order);
  res.status(201).json(order);
});

router.get("/:id", requireAuth, (req, res) => {
  // Safe lookalike: properly checks ownership
  const order = orders.get(req.params.id);
  if (!order || order.userId !== req.user.id) return res.status(404).end();
  res.json(order);
});

router.patch("/:id", requireAuth, (req, res) => {
  const order = orders.get(req.params.id);
  if (!order || order.userId !== req.user.id) return res.status(404).end();
  // Bug: mass assignment allows client to set status="paid", userId, or amountCents
  Object.assign(order, req.body);
  res.json(order);
});

module.exports = router;
