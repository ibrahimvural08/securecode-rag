"""Ollama ve Qdrant için ince istemciler (sadece `requests`, REST API).

qdrant-client kütüphanesi kullanılmıyor; böylece aynı kod Open WebUI
konteynerinin içinde de ek kurulum olmadan çalışır.
"""
import requests

from . import config

# nomic-embed-text, doküman ve sorgu için farklı ön ek bekler.
DOC_PREFIX = "search_document: "
QUERY_PREFIX = "search_query: "


class ServiceError(RuntimeError):
    pass


# ---------------------------------------------------------------- Ollama
def embed(texts, is_query=False, model=None):
    """Metin listesini vektör listesine çevirir."""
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
            f"Ollama'ya bağlanılamadı ({config.OLLAMA_URL}). Ollama açık mı?") from e
    if r.status_code == 404:
        raise ServiceError(
            f"Embedding modeli bulunamadı. Çalıştır: ollama pull {payload['model']}")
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
            f"Ollama'ya bağlanılamadı ({config.OLLAMA_URL}). Ollama açık mı?") from e
    if r.status_code == 404:
        raise ServiceError(
            f"Model bulunamadı. Çalıştır: ollama pull {payload['model']}")
    r.raise_for_status()
    return r.json()["message"]["content"]


# ---------------------------------------------------------------- Qdrant
def _q(method, path, **kw):
    try:
        r = requests.request(method, f"{config.QDRANT_URL}{path}",
                             timeout=config.REQUEST_TIMEOUT, **kw)
    except requests.ConnectionError as e:
        raise ServiceError(
            f"Qdrant'a bağlanılamadı ({config.QDRANT_URL}). "
            "Docker'da qdrant konteyneri çalışıyor mu?") from e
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
    """cwe_id, kaynak ve dil üzerinden doğrudan filtreleme için indeksler."""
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
        raise ServiceError(f"Qdrant upsert hatası: {r.text[:300]}")


def search(vector, limit=None, name=None, query_filter=None):
    name = name or config.COLLECTION
    limit = limit or config.TOP_K
    body = {"query": vector, "limit": limit, "with_payload": True}
    if query_filter:
        body["filter"] = query_filter
    r = _q("POST", f"/collections/{name}/points/query", json=body)
    if r.status_code == 404 and "Collection" in r.text:
        raise ServiceError(
            f"'{name}' koleksiyonu yok. Önce ingest.py veya restore_snapshot.py çalıştır.")
    if r.status_code == 404:  # eski Qdrant sürümü: /points/search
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
    """Belirli CWE numaralarının ana kayıtlarını doğrudan getirir."""
    if not cwe_ids:
        return []
    flt = {"must": [{"key": "cwe_id", "match": {"any": list(cwe_ids)}},
                    {"key": "source", "match": {"value": "cwe"}}]}
    pts, _ = scroll(name=name, limit=len(cwe_ids) * 2, with_vector=False, query_filter=flt)
    return pts
