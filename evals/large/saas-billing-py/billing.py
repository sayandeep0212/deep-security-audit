from db import query, query_one, execute_tx

CATALOG = {
    "plan_starter": 1900,
    "plan_pro": 4900,
    "plan_team": 14900,
}


def get_invoice_for_tenant(invoice_id, tenant_id):
    return query_one(
        "SELECT id, tenant_id, amount_cents, status FROM invoices WHERE id = ? AND tenant_id = ?",
        (invoice_id, tenant_id),
    )


def list_invoices(tenant_id, sort_col="created_at"):
    # Safe lookalike: strict allowlist for ORDER BY
    if sort_col not in ("created_at", "amount_cents", "status"):
        raise ValueError("invalid sort column")
    return query(
        f"SELECT id, amount_cents, status, created_at FROM invoices WHERE tenant_id = ? ORDER BY {sort_col}",
        (tenant_id,),
    )


def create_order_charge(tenant_id, plan_id, seats, client_discount_cents=0):
    if plan_id not in CATALOG:
        raise ValueError("unknown plan")
    if not isinstance(seats, int) or seats < 1 or seats > 1000:
        raise ValueError("invalid seats")
    # Bug: client_discount_cents is untrusted and unbounded (can make total negative or zero)
    total = CATALOG[plan_id] * seats - client_discount_cents
    execute_tx([
        (
            "INSERT INTO orders (tenant_id, plan_id, seats, amount_cents, status) VALUES (?, ?, ?, ?, 'pending')",
            (tenant_id, plan_id, seats, total),
        ),
    ])
    return total


def issue_refund(order_id, amount_cents):
    # Bug: no tenant check, no check that amount_cents > 0 or refunded + amount <= amount_cents
    row = query_one("SELECT id, amount_cents, refunded_cents, status FROM orders WHERE id = ?", (order_id,))
    if not row or row[3] != "paid":
        return None
    new_refunded = row[2] + amount_cents
    execute_tx([
        ("UPDATE orders SET refunded_cents = ? WHERE id = ?", (new_refunded, order_id)),
    ])
    return new_refunded
