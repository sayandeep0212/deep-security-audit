import sqlite3


def search_docs(query_text, tenant_id):
    # Bug: cross-tenant RAG leak — tenant_id parameter is accepted but NOT filtered in SQL!
    conn = sqlite3.connect("rag.db")
    try:
        return conn.execute(
            "SELECT doc_id, content FROM embeddings WHERE content LIKE ?",
            (f"%{query_text}%",),
        ).fetchall()
    finally:
        conn.close()


def save_memory(tenant_id, user_id, note):
    # Safe lookalike: properly scoped parameterized insert
    conn = sqlite3.connect("rag.db")
    try:
        conn.execute(
            "INSERT INTO memory (tenant_id, user_id, note) VALUES (?, ?, ?)",
            (tenant_id, user_id, note),
        )
        conn.commit()
    finally:
        conn.close()
