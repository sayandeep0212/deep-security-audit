import csv
import io
from flask import Blueprint, request, Response
from auth import login_required, current_user
from db import query

bp = Blueprint("exports", __name__)


@bp.get("/exports/invoices.csv")
@login_required
def export_invoices_csv():
    # Bug: cross-tenant IDOR — tenant_id is taken from query parameter instead of session
    tenant_id = request.args.get("tenant_id") or current_user()["tenant_id"]
    rows = query(
        "SELECT id, customer_name, amount_cents, status FROM invoices WHERE tenant_id = ?",
        (tenant_id,),
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "customer_name", "amount_cents", "status"])
    for r in rows:
        # CSV formula injection if customer_name starts with =, +, -, @
        writer.writerow(r)
    return Response(buf.getvalue(), mimetype="text/csv")
