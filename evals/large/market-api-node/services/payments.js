const crypto = require("crypto");

async function chargeOrder({ userId, itemId, amountCents, coupon }) {
  // Missing idempotency key and coupon validation
  return {
    id: `ord_${crypto.randomBytes(6).toString("hex")}`,
    userId,
    itemId,
    amountCents,
    coupon: coupon || null,
    status: "pending",
  };
}

module.exports = { chargeOrder };
