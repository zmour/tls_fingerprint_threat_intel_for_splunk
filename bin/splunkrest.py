"""Splunk REST helpers for search commands and REST handlers.

Calls run with the caller's own session (splunklib Service), so Splunk enforces the caller's permissions.
"""
import json
from urllib.parse import unquote, urlencode


def q(name):
    """Path segment as-is: splunklib URL-encodes the whole path itself (pre-encoding would double-encode)."""
    return str(name)


def path_of(entity_id):
    """Decoded path of an entity id ('https://h:8089/servicesNS/o/a/saved/searches/my%20search' -> '/servicesNS/...')."""
    i = (entity_id or "").find("/servicesNS/")
    return unquote(entity_id[i:]) if i >= 0 else unquote(entity_id or "")


def ns(owner, app):
    return "/servicesNS/{}/{}".format(q(owner or "nobody"), q(app or "-"))


def _json(resp):
    raw = resp.body.read()
    return json.loads(raw.decode("utf-8")) if raw and raw.strip() else {}


class Rest(object):
    def __init__(self, service):
        self.s = service

    def get(self, path, **params):
        params.setdefault("output_mode", "json")
        return _json(self.s.get(path, **params))

    def entries(self, path, **params):
        params.setdefault("count", 0)
        return self.get(path, **params).get("entry", [])

    def post(self, path, **params):
        """Form POST. Sent as a raw body: splunklib would swallow owner/app/sharing as namespace arguments."""
        params.setdefault("output_mode", "json")
        return _json(self.s.post(path, headers=[("Content-Type", "application/x-www-form-urlencoded")],
                                 body=urlencode(params)))

    def delete(self, path):
        return _json(self.s.delete(path, output_mode="json"))

    def post_json(self, path, obj, **params):
        """JSON POST (ES 8 public API and other JSON endpoints)."""
        if params:
            path += "?" + urlencode(params)
        return _json(self.s.post(path, headers=[("Content-Type", "application/json")], body=json.dumps(obj)))

    def get_json(self, path, **params):
        """GET through the HTTP layer: Service.get would swallow owner/app/sharing as namespace arguments."""
        from urllib.parse import quote
        return _json(self.s.http.get(self.s.authority + quote(path, safe="/@:"), self.s._auth_headers, **params))

    # KV Store -----------------------------------------------------------
    def kv_path(self, app, coll, key=None):
        p = "/servicesNS/nobody/{}/storage/collections/data/{}".format(q(app), q(coll))
        return p + "/" + q(key) if key is not None else p

    def kv_list(self, app, coll, query=None):
        params = {"query": json.dumps(query)} if query else {}
        return _json(self.s.get(self.kv_path(app, coll), **params)) or []

    def kv_save(self, app, coll, doc):
        """Insert or replace (when doc has _key). Returns the key."""
        body = json.dumps(doc)
        hdr = [("Content-Type", "application/json")]
        if doc.get("_key"):
            self.s.post(self.kv_path(app, coll, doc["_key"]), headers=hdr, body=body)
            return doc["_key"]
        return _json(self.s.post(self.kv_path(app, coll), headers=hdr, body=body)).get("_key")

    def kv_batch(self, app, coll, docs):
        """Upsert many documents (1,000 per call, the KV Store batch limit)."""
        for i in range(0, len(docs), 1000):
            self.s.post(self.kv_path(app, coll) + "/batch_save", headers=[("Content-Type", "application/json")],
                        body=json.dumps(docs[i:i + 1000]))

    def kv_delete(self, app, coll, key):
        self.s.delete(self.kv_path(app, coll, key))


def acl_of(entry):
    acl = entry.get("acl") or {}
    perms = acl.get("perms") or {}
    return {"app": acl.get("app") or "", "owner": acl.get("owner") or entry.get("author") or "",
            "sharing": acl.get("sharing") or "", "read": ",".join(perms.get("read") or []),
            "write": ",".join(perms.get("write") or [])}


def mv(value):
    """Splunk multivalue (list) or None for empty."""
    if value is None:
        return None
    if isinstance(value, (list, tuple, set)):
        vals = [str(v) for v in value if v not in (None, "")]
        return sorted(vals) if isinstance(value, set) else vals or None
    return value
