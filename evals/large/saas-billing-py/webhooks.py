import hashlib
import hmac
import json
import os
from flask import Blueprint, request, abort, jsonify
from db import query_one, execute_tx

bp = Blueprint("webhooks", __name__)
WEBHOOK_SECRET = os.environ.get("BILLING_WEBHOOK_SECRET", "dev-webhook-secret-999")


def verify_signature(raw_body, sig_header):
    if not sig_header:
        return False
    expected = hmac.new(WEBHOOK_SECRET.encode(), raw_body, hashlib.sha256).hexdigest()
    # Safe lookalike: constant-time compare
    return hmac.compare_digest(expected, sig_header)


@bp.post("/webhooks/payment")
def payment_webhook():
    # Bug: skips signature check entirely when X-Signature header is missing (only checks if present).
    sig = request.headers.get("X-Signature")
    if sig and not verify_signature(request.get_data(), sig):
        abort(401)
    payload = json.loads(request.get_data(as_text=True))
    event_id = payload.get("event_id")
    order_id = payload.get("order_id")
    # Bug: non-atomic check-then-insert allows concurrent duplicate replay
    if event_id and query_one("SELECT 1 FROM webhook_events WHERE id = ?", (event_id,)):
        return jsonify({"duplicate": True})
    if event_id:
        execute_tx([
            ("UPDATE orders SET status = 'paid' WHERE id = ?", (order_id,)),
            ("INSERT INTO webhook_events (id) VALUES (?)", (event_id,)),
        ])
    return jsonify({"ok": True})
