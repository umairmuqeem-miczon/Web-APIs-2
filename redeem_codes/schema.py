"""OpenAPI post-processing for the redeem-code projects.

The `/api/<slug>/*` endpoints are protected by the keystore device signature, which is not a DRF authentication class, so
drf-spectacular would otherwise show the project-wide API-key auth. This hook documents the real headers on each project's
operations only (the other apps' docs are untouched), with that project's own signing scheme.
"""

import copy

from .projects import PROJECTS

UNSIGNED = ("auth/challenge", "auth/enroll")
_PROMO_RELS = ("auth/challenge", "auth/enroll", "redeem", "status")
_PROMO_SUMMARIES = {
    "auth/challenge": "Request an enrollment challenge (unsigned)",
    "auth/enroll": "Enroll a device (unsigned)",
    "redeem": "Redeem the code (keystore-signed)",
    "status": "Is redeeming available? (keystore-signed)",
}


def _signed_headers(project):
    return [
        ("X-Device-Id", f"Device UUID returned by POST {project.prefix}auth/enroll."),
        ("X-Timestamp", "Unix seconds; must be within 300 s of server time."),
        ("X-Nonce", "8-128 chars, unique per request (replay protection)."),
        (
            "X-Signature",
            f"Base64 DER ECDSA/SHA-256 over '{project.scheme}\\nMETHOD\\npath\\nquery\\ndeviceId\\ntimestamp\\nnonce\\nsha256hex(body)'.",
        ),
    ]


def _header(name, description):
    return {
        "in": "header",
        "name": name,
        "required": True,
        "schema": {"type": "string"},
        "description": description,
    }


def document_device_signature(result, generator, request, public):
    schemes = result.setdefault("components", {}).setdefault("securitySchemes", {})
    schemes["DeviceSignature"] = {
        "type": "apiKey",
        "in": "header",
        "name": "X-Signature",
        "description": "Android Keystore device signature. Also send X-Device-Id, "
        "X-Timestamp and X-Nonce (see the header parameters on each operation).",
    }

    for path, item in result.get("paths", {}).items():
        project = next((p for p in PROJECTS if path.startswith(p.prefix)), None)
        if project is None:
            continue
        rel = path[len(project.prefix):]
        for method, op in item.items():
            if not isinstance(op, dict) or method.startswith("x-"):
                continue
            if rel.startswith(UNSIGNED):
                op["security"] = []
            else:
                op["security"] = [{"DeviceSignature": []}]
                existing = {p.get("name") for p in op.get("parameters", [])}
                op.setdefault("parameters", []).extend(
                    _header(n, d) for n, d in _signed_headers(project) if n not in existing
                )
    return result


def _managed_signed_headers(project):
    prefix = f"/api/promo/{project.slug}/"
    return [
        ("X-Device-Id", f"Device UUID returned by POST {prefix}auth/enroll."),
        ("X-Timestamp", "Unix seconds; must be within 300 s of server time."),
        ("X-Nonce", "8-128 chars, unique per request (replay protection)."),
        (
            "X-Signature",
            f"Base64 DER ECDSA/SHA-256 over '{project.scheme}\\nMETHOD\\npath\\nquery\\ndeviceId\\ntimestamp\\nnonce\\nsha256hex(body)'.",
        ),
    ]


def _apply_managed_op(op, project, rel):
    name = project.name or project.project_key
    op["tags"] = [project.project_key]
    op["summary"] = f"{name}: {_PROMO_SUMMARIES.get(rel, rel)}"
    op["description"] = f"{name} — /api/promo/{project.slug}/{rel}"
    # The slug is concrete now, so drop its path parameter.
    op["parameters"] = [p for p in op.get("parameters", []) if p.get("name") != "slug"]
    if rel in UNSIGNED:
        op["security"] = []
    else:
        op["security"] = [{"DeviceSignature": []}]
        existing = {p.get("name") for p in op["parameters"]}
        op["parameters"].extend(
            _header(n, d) for n, d in _managed_signed_headers(project) if n not in existing
        )


def expand_managed_promo_projects(result, generator, request, public):
    """Expand the single generic ``/api/promo/{slug}/*`` group into one tagged
    section per active TaskZone-managed project, so each project's redeem API has
    its own Swagger anchor (``#/<project_key>``) like the static projects.

    Fail-safe by design: any error (e.g. the table not migrated yet) leaves the
    schema untouched — a docs hook must never break schema generation.
    """
    try:
        from .models import ManagedRedeemProject

        projects = list(
            ManagedRedeemProject.objects.filter(active=True).only("project_key", "slug", "scheme", "name")
        )
        paths = result.get("paths", {})
        templates = {rel: paths.get(f"/api/promo/{{slug}}/{rel}") for rel in _PROMO_RELS}
        if not projects or not any(templates.values()):
            return result

        schemes = result.setdefault("components", {}).setdefault("securitySchemes", {})
        schemes.setdefault("DeviceSignature", {
            "type": "apiKey", "in": "header", "name": "X-Signature",
            "description": "Android Keystore device signature. Also send X-Device-Id, X-Timestamp and X-Nonce.",
        })
        tags = result.setdefault("tags", [])
        known = {t.get("name") for t in tags if isinstance(t, dict)}

        for project in projects:
            if project.project_key not in known:
                tags.append({"name": project.project_key,
                             "description": f"{project.name or project.project_key} — redeem code API"})
                known.add(project.project_key)
            for rel, tmpl in templates.items():
                if not tmpl:
                    continue
                item = copy.deepcopy(tmpl)
                for method, op in item.items():
                    if isinstance(op, dict) and not method.startswith("x-"):
                        op["operationId"] = f"{op.get('operationId', 'promo')}_{project.slug.replace('-', '_')}"
                        _apply_managed_op(op, project, rel)
                result["paths"][f"/api/promo/{project.slug}/{rel}"] = item

        for rel in _PROMO_RELS:
            result["paths"].pop(f"/api/promo/{{slug}}/{rel}", None)
    except Exception:  # noqa: BLE001 — never break schema generation
        pass
    return result
