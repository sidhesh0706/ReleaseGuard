"""Intentionally vulnerable, synthetic document-service fixture. In-process only."""

DOCUMENTS = {
    "doc-a": {"owner": "alice", "title": "Alice's roadmap"},
    "doc-b": {"owner": "bob", "title": "Bob's budget"},
}


def handle(path, actor=None, document_id="doc-a"):
    if path == "/api/documents":
        if actor is None:
            return 401, {}
        document = DOCUMENTS.get(document_id)
        if document is None:
            return 404, {}
        return 200, {"title": document["title"]}
    if path == "/api/admin":
        if actor is None:
            return 401, {}
        return 200, {"count": len(DOCUMENTS)}
    return 404, {}
