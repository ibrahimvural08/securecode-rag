"""Thin clients for Ollama and Qdrant (only `requests`, REST API).

The qdrant-client library is not used, so the same code also runs inside the
Open WebUI container without any extra installation.
"""
import requests

from . import config

# nomic-embed-text expects different prefixes for documents and queries.
DOC_PREFIX = "search_document: "
QUERY_PREFIX = "search_query: "


class ServiceError(RuntimeError):
    pass


# ---------------------------------------------------------------- Ollama
def embed(texts, is_query=False, model=None):
    """Turns a list of texts into a list of vectors."""
    if isinstance(texts, str):
        texts = [texts]
    prefix = QUERY_PREFIX if is_query else DOC_PREFIX
    payload = {
        "model": model or config.EMBED_MODEL,
        "input": [prefix + t for t in texts],
        "truncate": True,
    }
    try:
        r = requests.post(f"{config.OLLAMA_URL}/api/embed", json=payload,
                          timeout=config.REQUEST_TIMEOUT)
    except requests.ConnectionError as e:
        raise ServiceError(
            f"Could not connect to Ollama ({config.OLLAMA_URL}). Is Ollama running?") from e
    if r.status_code == 404:
        raise ServiceError(
            f"Embedding model not found. Run: ollama pull {payload['model']}")
    r.raise_for_status()
    return r.json()["embeddings"]


def chat(messages, model=None, json_mode=False, temperature=0.1, num_ctx=None):
    payload = {
        "model": model or config.CHAT_MODEL,
        "messages": messages,
        "stream": False,
        "options": {"temperature": temperature,
                    "num_ctx": num_ctx or config.NUM_CTX,
                    "num_predict": 2048},
    }
    if json_mode:
        payload["format"] = "json"
    try:
        r = requests.post(f"{config.OLLAMA_URL}/api/chat", json=payload,
                          timeout=config.REQUEST_TIMEOUT)
    except requests.ConnectionError as e:
        raise ServiceError(
            f"Could not connect to Ollama ({config.OLLAMA_URL}). Is Ollama running?") from e
    if r.status_code == 404:
        raise ServiceError(
            f"Model not found. Run: ollama pull {payload['model']}")
    r.raise_for_status()
    return r.json()["message"]["content"]


# ---------------------------------------------------------------- Qdrant
def _q(method, path, **kw):
    try:
        r = requests.request(method, f"{config.QDRANT_URL}{path}",
                             timeout=config.REQUEST_TIMEOUT, **kw)
    except requests.ConnectionError as e:
        raise ServiceError(
            f"Could not connect to Qdrant ({config.QDRANT_URL}). "
            "Is the qdrant container running in Docker?") from e
    return r


def collection_exists(name=None):
    return _q("GET", f"/collections/{name or config.COLLECTION}").status_code == 200


def recreate_collection(dim, name=None):
    name = name or config.COLLECTION
    _q("DELETE", f"/collections/{name}")
    r = _q("PUT", f"/collections/{name}",
           json={"vectors": {"size": dim, "distance": "Cosine"}})
    r.raise_for_status()
    ensure_indexes(name)


def ensure_indexes(name=None):
    """Creates indexes for direct filtering by cwe_id, source and language."""
    for field in ("cwe_id", "source", "lang"):
        _q("PUT", f"/collections/{name or config.COLLECTION}/index?wait=true",
           json={"field_name": field, "field_schema": "keyword"}).raise_for_status()


def delete_points(ids, name=None):
    _q("POST", f"/collections/{name or config.COLLECTION}/points/delete?wait=true",
       json={"points": list(ids)}).raise_for_status()


def upsert(points, name=None):
    r = _q("PUT", f"/collections/{name or config.COLLECTION}/points?wait=true",
           json={"points": points})
    if r.status_code >= 400:
        raise ServiceError(f"Qdrant upsert error: {r.text[:300]}")


def search(vector, limit=None, name=None, query_filter=None):
    name = name or config.COLLECTION
    limit = limit or config.TOP_K
    body = {"query": vector, "limit": limit, "with_payload": True}
    if query_filter:
        body["filter"] = query_filter
    r = _q("POST", f"/collections/{name}/points/query", json=body)
    if r.status_code == 404 and "Collection" in r.text:
        raise ServiceError(
            f"Collection '{name}' does not exist. Run ingest.py or restore_snapshot.py first.")
    if r.status_code == 404:  # older Qdrant version: /points/search
        body = {"vector": vector, "limit": limit, "with_payload": True}
        if query_filter:
            body["filter"] = query_filter
        r = _q("POST", f"/collections/{name}/points/search", json=body)
        r.raise_for_status()
        return r.json()["result"]
    r.raise_for_status()
    return r.json()["result"]["points"]


def scroll(name=None, limit=256, offset=None, with_vector=True, query_filter=None):
    body = {"limit": limit, "with_payload": True, "with_vector": with_vector}
    if offset is not None:
        body["offset"] = offset
    if query_filter:
        body["filter"] = query_filter
    r = _q("POST", f"/collections/{name or config.COLLECTION}/points/scroll", json=body)
    r.raise_for_status()
    res = r.json()["result"]
    return res["points"], res.get("next_page_offset")


def get_by_cwe(cwe_ids, name=None):
    """Fetches the main records of the given CWE numbers directly."""
    if not cwe_ids:
        return []
    flt = {"must": [{"key": "cwe_id", "match": {"any": list(cwe_ids)}},
                    {"key": "source", "match": {"value": "cwe"}}]}
    pts, _ = scroll(name=name, limit=len(cwe_ids) * 2, with_vector=False, query_filter=flt)
    return pts
