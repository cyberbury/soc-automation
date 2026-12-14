"""Azure Function (Python v2 programming model) exposing IOC enrichment over HTTP.

POST /api/enrich  {"text": "..."}  or  {"indicators": ["1.2.3.4", "evil.com"]}

Called from a Sentinel playbook (Logic App) with the incident's entities; the Logic App
posts the returned Markdown as an incident comment. See README.md in this folder.
"""

import json

import azure.functions as func
from handler import build_enricher, handle_enrich

app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)
_enricher = None


def _json(payload: dict, status: int) -> func.HttpResponse:
    return func.HttpResponse(json.dumps(payload, ensure_ascii=False), status_code=status,
                             mimetype="application/json")


@app.route(route="enrich", methods=["POST"])
def enrich(req: func.HttpRequest) -> func.HttpResponse:
    global _enricher
    if _enricher is None:  # reuse providers and cache across invocations on a warm instance
        _enricher = build_enricher()
    try:
        body = req.get_json()
    except ValueError:
        return _json({"error": "body must be JSON"}, 400)
    status, payload = handle_enrich(body, _enricher)
    return _json(payload, status)
