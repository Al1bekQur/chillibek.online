import asyncio
import json
import re
import secrets
import ipaddress
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError

from .config import WAFSettings
from .dashboard import dashboard_router, require_dashboard_auth
from .policy import Policy, PolicyStore
from .rules import RULES, REQUEST_CATEGORIES, inspect_headers, inspect_values, normalize_for_detection
from .cloud_rules import credential_leak
from .behaviour import WINDOW as BEHAVIOUR_WINDOW, activity, assess, load_forest
from .ml_anomaly import anomaly, load_model
from .parsing import request_values
from .protocol import ProtocolGuard
from .settings_api import settings_router
from .enforcement import RequestPolicy
from .csp_policy import response_headers as csp_headers
from .csp_reporting import csp_router
from .frontend import frontend_router


HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}
SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key"}
INSPECTED_HEADERS = {"user-agent", "content-type", "accept", "referer"}
RULE_SCORES = {rule.rule_id: rule.score for rule in RULES}


def create_app(settings: WAFSettings | None = None) -> FastAPI:
    settings = settings or WAFSettings()
    load_forest()
    load_model()  # A missing or damaged model must fail at startup, not silently disable ML-001.
    app = FastAPI(title="Chillibek WAF", version="0.2.0", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    store = PolicyStore(settings.policy_path or settings.log_path.parent / "policy.sqlite3")
    app.state.policy_store = store
    app.include_router(dashboard_router(settings))
    app.include_router(settings_router(settings, store))
    app.include_router(csp_router(settings, store))

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, error):
        # Default validation errors echo rejected inputs, potentially secrets.
        return JSONResponse({'detail': [{'type': item['type'], 'loc': item['loc']} for item in error.errors()]}, status_code=422)

    @app.middleware("http")
    async def management_security(request: Request, call_next):
        management = request.url.path == "/waf-api" or request.url.path.startswith(("/waf-api/", "/dashboard", "/settings"))
        try:
            request.state.policy_snapshot = store.read()
            if management:
                # Authentication, authorization, login throttling and audit never depend on policy toggles.
                actor = None
                try:
                    actor = require_dashboard_auth(request, settings)
                except HTTPException:
                    pass
                if request.url.path == "/dashboard/login" and request.method == "POST" and store.over_limit(
                    "login", request.client.host if request.client else "unknown", 5, 60
                ):
                    store.audit(actor, "access", {"path": "/dashboard/login", "status": 429})
                    return JSONResponse({"detail": "Too many login attempts."}, status_code=429)
                # Authenticate before body validation, even for malformed mutation requests.
                if request.url.path == "/waf-api" or request.url.path.startswith("/waf-api/"):
                    try:
                        require_dashboard_auth(request, settings)
                    except HTTPException as error:
                        store.audit(None, "access", {"path": safe_path(request.url.path), "status": error.status_code})
                        return JSONResponse({"detail": error.detail}, status_code=error.status_code,
                                            headers={"Cache-Control": "no-store"})
            response = await call_next(request)
            if management:
                store.audit(actor, "access", {"path": safe_path(request.url.path), "method": request.method,
                                               "status": response.status_code})
                response.headers["Cache-Control"] = "no-store"
                response.headers["X-Frame-Options"] = "DENY"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers['X-Frame-Options'] = 'DENY'
            response.headers['Referrer-Policy'] = 'no-referrer'
            if response.headers.get('content-type', '').split(';')[0] == 'text/html':
                response.headers.update(csp_headers(Policy.model_validate(request.state.policy_snapshot['policy'])))
            if request.url.scheme == 'https':
                response.headers['Strict-Transport-Security'] = 'max-age=31536000'
            return response
        except (sqlite3.Error, OSError):
            return JSONResponse({"detail": "WAF policy storage unavailable."}, status_code=503,
                                headers={"Cache-Control": "no-store"})

    @app.get("/health")
    async def health() -> dict[str, str]:
        store.read()
        return {
            "status": "ok",
            "component": "chillibek-waf",
        }

    app.include_router(frontend_router(settings))

    @app.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
    async def proxy(path: str, request: Request) -> Response:
        # One immutable snapshot per request; a committed update is used by the next request,
        # including requests handled by another worker using the same durable volume.
        snapshot = request.state.policy_snapshot
        policy = Policy.model_validate(snapshot["policy"])
        context = RequestPolicy(policy, snapshot['revision'], store, settings.allow_disabled_mode)
        request.state.policy_revision = context.revision
        if not settings.allow_disabled_mode and (
            policy.mode == "disabled" or not policy.brute_force
        ):
            _write_log(settings, request, 'blocked', ['POLICY-001'], 0, 503, policy)
            return JSONResponse(
                {"detail": "Stored security policy violates mandatory production login protection."},
                status_code=503,
            )
        matched_rules, risk_score = [], 0
        block_status = 403
        ip = request.client.host if request.client else "0.0.0.0"
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            ip = "0.0.0.0"
        route = safe_path(request.url.path)
        # Operator IP holds cover all backend traffic in Block mode. Automatic
        # login locks are admitted once, at the authentication boundary below.
        ip_block = store.blocked_ip(ip) if policy.mode == 'block' else None
        if ip_block and ip_block['manual']:
            status = 403
            _write_log(settings, request, "blocked", [ip_block["rule_id"]], settings.block_threshold, status, policy)
            return JSONResponse(
                {"success": False, "message": "Request blocked by WAF."},
                status_code=status,
            )
        if policy.mode != "disabled" and policy.rate_limiting:
            global_limited = store.over_limit(
                "proxy", ip, min(policy.rate_limit_requests, settings.rate_limit_requests),
                policy.rate_limit_window_seconds,
            )
            route_limited = store.over_limit(
                "route:" + route, ip, min(policy.route_limit_requests, settings.route_limit_requests),
                policy.route_limit_window_seconds,
            )
            if global_limited or route_limited:
                matched_rules.append("RATE-001")
                risk_score += settings.block_threshold
                block_status = 429
        if policy.mode != "disabled" and policy.suspicious_headers and inspect_headers(request.headers):
            matched_rules.append("HEADER-001")
            risk_score += settings.block_threshold
        if matched_rules and policy.mode == "block":
            _write_log(settings, request, "blocked", matched_rules, risk_score, block_status, policy)
            return JSONResponse({"success": False, "message": "Request blocked by WAF."}, status_code=block_status)

        chunks, size = [], 0
        oversized = False
        async for chunk in request.stream():
            size += len(chunk)
            effective_request_limit = min(policy.request_size_bytes, settings.max_request_bytes)
            if policy.mode != "disabled" and policy.request_size and size > effective_request_limit:
                oversized = True
                if policy.mode == "block":
                    _write_log(settings, request, "blocked", ["SIZE-001"], 10, 413, policy)
                    return JSONResponse({"success": False, "message": "Request too large."}, status_code=413)
            chunks.append(chunk)
        body = b"".join(chunks)
        if oversized:
            matched_rules.append("SIZE-001")
            risk_score += 10
        enabled = set() if policy.mode == "disabled" else {
            name for name in REQUEST_CATEGORIES if getattr(policy, name)
        }
        try:
            fields = request_values('/' + path, request.url.query, request.headers.get('content-type', ''), body)
            values = fields + _transport_values(request)
            detected, score = inspect_values(values, enabled)
            referer = request.headers.get('referer')
            if referer is not None:
                # A Referer naturally holds the visitor's own page URL (possibly a
                # local development origin), so it is not an SSRF target. It is
                # still inspected by every other detector.
                extra, _ = inspect_values([referer], enabled - {'ssrf'})
                added = [rule for rule in extra if rule not in detected]
                detected = detected + added
                score += sum(RULE_SCORES[rule] for rule in added)
            if policy.mode != 'disabled' and policy.ml_anomaly:
                ml_score, request.state.ml_reason = anomaly(_ml_values(route, fields), normalize_for_detection)
                request.state.ml_score = round(ml_score, 3)
                if ml_score >= 1:
                    detected = detected + ['ML-001']
                    # In observation the event is recorded without adding risk.
                    score += settings.block_threshold if policy.ml_blocking else 0
        except (ValueError, UnicodeError, RecursionError):
            _write_log(settings, request, 'blocked', ['PARSE-001'], 0, 400, policy)
            return JSONResponse({'detail': 'Malformed request data.'}, status_code=400)
        matched_rules.extend(detected)
        risk_score += score
        if risk_score >= settings.block_threshold and policy.mode == "block":
            _write_log(settings, request, "blocked", matched_rules, risk_score, 403, policy)
            return JSONResponse({"success": False, "message": "Request blocked by WAF."}, status_code=403)

        if policy.mode != "disabled" and policy.bot_detection:
            # 404s are counted from actual upstream outcomes, not User-Agent labels.
            if store.probe_blocked(ip, policy.bot_detection_limit, policy.bot_detection_window_seconds):
                matched_rules.append('BOT-001')
                risk_score += settings.block_threshold
                if policy.mode == 'block':
                    _write_log(settings, request, 'blocked', matched_rules, risk_score, 429, policy)
                    return JSONResponse({'detail': 'Temporary probe limit.'}, status_code=429)
        if policy.mode != 'disabled' and policy.behaviour_ml:
            behaviour_score = assess(store.behaviour(ip, BEHAVIOUR_WINDOW), activity(request.method, route), time.time())
            request.state.behaviour_score = round(behaviour_score, 3)
            if behaviour_score >= 1:
                matched_rules.append('BEHAV-001')
                if policy.behaviour_blocking:
                    risk_score += settings.block_threshold
                    if policy.mode == 'block':
                        # Refused requests are not recorded, so the client recovers by slowing down.
                        _write_log(settings, request, 'blocked', matched_rules, risk_score, 429, policy)
                        return JSONResponse({'detail': 'Unusual request behaviour. Try again later.'}, status_code=429)
        upstream_url = _build_upstream_url(settings, path, request.url.query)
        headers = _forward_headers(request.headers)
        headers["x-forwarded-for"] = ip
        headers["x-forwarded-proto"] = request.url.scheme
        headers["x-forwarded-host"] = request.headers.get("host", "")

        lease = 'proxy:' + secrets.token_hex(16)
        acquired = False
        if policy.mode != "disabled" and policy.rate_limiting:
            acquired = store.acquire(lease, ip, settings.max_concurrent_requests,
                                     settings.max_concurrent_per_ip, settings.request_timeout_seconds + 30)
            if not acquired:
                matched_rules.append('CONCURRENT-001')
                risk_score += settings.block_threshold
                if policy.mode == 'block':
                    _write_log(settings, request, 'blocked', matched_rules, settings.block_threshold, 429, policy)
                    return JSONResponse({'detail': 'Too many concurrent requests.'}, status_code=429)
        try:
            async with httpx.AsyncClient(
                timeout=settings.upstream_timeout_seconds,
                transport=settings.upstream_transport,
            ) as client:
                upstream_response = await asyncio.wait_for(client.request(
                    request.method,
                    upstream_url,
                    content=body,
                    headers=headers,
                    extensions={'waf_context': context},
                ), timeout=settings.request_timeout_seconds)
        except asyncio.TimeoutError:
            _write_log(settings, request, 'upstream_error', ['TIMEOUT-001'], 0, 504, policy)
            return JSONResponse({'detail': 'Upstream request timed out.'}, status_code=504)
        except httpx.HTTPError:
            _write_log(settings, request, "upstream_error", matched_rules, risk_score, 502, policy)
            return JSONResponse({"success": False, "message": "Upstream unavailable."}, status_code=502)
        finally:
            if acquired:
                store.release(lease)

        if policy.mode != 'disabled' and policy.behaviour_ml:
            store.record_behaviour(ip, activity(request.method, route), upstream_response.status_code >= 400, BEHAVIOUR_WINDOW)
        matched_rules.extend(context.rules)
        if 'AUTH-001' in context.rules:
            risk_score += settings.block_threshold
        if policy.mode != "disabled" and policy.bot_detection and upstream_response.status_code == 404:
            store.over_limit('probes', ip, policy.bot_detection_limit, policy.bot_detection_window_seconds)
            matched_rules.append('BOT-PROBE-001')

        if (policy.mode != "disabled" and policy.credential_leak and
                credential_leak(upstream_response.content, upstream_response.headers.get("content-type", ""))):
            # Data-loss prevention: never let cloud keys or private keys leave
            # the backend, whatever bug or misconfiguration put them in a response.
            matched_rules.append('LEAK-001')
            risk_score += settings.block_threshold
            if policy.mode == "block":
                _write_log(settings, request, "blocked", matched_rules, risk_score, 502, policy)
                return JSONResponse({"success": False, "message": "Response blocked by WAF: credential leak prevented."},
                                    status_code=502)
        response_headers = _response_headers(upstream_response.headers)
        decision = 'blocked' if context.blocked else 'detected' if matched_rules else 'allowed'
        _write_log(settings, request, decision, matched_rules, risk_score, upstream_response.status_code, policy)
        response = Response(
            content=upstream_response.content,
            status_code=upstream_response.status_code,
            headers=response_headers,
            media_type=upstream_response.headers.get("content-type"),
        )
        if settings.forward_upstream_cookies:
            # The in-process WSGI adapter must preserve existing Flask sessions,
            # including multiple Set-Cookie headers. Cookie values are never logged.
            for cookie in upstream_response.headers.get_list("set-cookie"):
                response.headers.append("set-cookie", cookie)
        return response

    app.add_middleware(ProtocolGuard, settings=settings, store=store)
    return app


def safe_path(path):
    """Only known route templates enter logs/counter keys; never arbitrary path data."""
    if path in {'/api/menu', '/api/menu/add', '/api/staff/login', '/api/orders', '/api/orders/archive',
                '/dashboard', '/dashboard/login', '/dashboard/logout', '/settings', '/settings/',
                '/waf-api', '/waf-api/settings', '/waf-api/settings/reset'}:
        return path
    if re.fullmatch(r'/api/(?:orders|menu/(?:edit|delete))/[0-9]+', path):
        return re.sub(r'/[0-9]+$', '/:id', path)
    return '/[unrecognized]'


def _ml_values(route: str, fields: list[str]) -> list[str]:
    # A strong password is random punctuation and must never look anomalous.
    # Keys directly precede their values; signature rules still inspect both.
    if route != '/api/staff/login':
        return fields
    return [value for index, value in enumerate(fields) if index == 0 or fields[index - 1] != 'password']


def _transport_values(request: Request) -> list[str]:
    values = [request.scope.get('raw_path', b'').decode('utf-8', 'replace')]
    for name, value in request.headers.items():
        if name.lower() in INSPECTED_HEADERS - {"referer"}:
            values.append(value)
    return values


def _is_textual(content_type: str) -> bool:
    lowered = content_type.lower()
    return (
        lowered.startswith("text/")
        or "json" in lowered
        or "xml" in lowered
        or "x-www-form-urlencoded" in lowered
    )


def _build_upstream_url(settings: WAFSettings, path: str, query: str) -> str:
    base = settings.upstream_base_url.rstrip("/")
    url = f"{base}/{path}"
    if query:
        url = f"{url}?{query}"
    return url


def _forward_headers(headers: Mapping[str, str]) -> dict[str, str]:
    forwarded = {}
    connection_tokens = {value.strip().lower() for value in headers.get('connection', '').split(',')}
    for name, value in headers.items():
        lowered = name.lower()
        if lowered in HOP_BY_HOP_HEADERS | connection_tokens or lowered in {"host", "forwarded", "x-real-ip", "content-length"} or lowered.startswith("x-forwarded-"):
            continue
        forwarded[name] = value
    return forwarded


def _response_headers(headers: httpx.Headers) -> dict[str, str]:
    connection_tokens = {value.strip().lower() for value in headers.get('connection', '').split(',')}
    return {
        name: value
        for name, value in headers.items()
        if name.lower() not in HOP_BY_HOP_HEADERS | SENSITIVE_HEADERS | connection_tokens | {'content-length', 'content-encoding'}
    }


def _write_log(
    settings: WAFSettings,
    request: Request,
    decision: str,
    matched_rules: list[str],
    risk_score: int,
    status_code: int,
    policy: Policy,
) -> None:
    if not policy.event_logging:
        return
    log_path: Path = settings.log_path
    log_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "client_ip": request.client.host if request.client else "unknown",
        "method": request.method,
        "path": safe_path(request.url.path),
        "query_present": bool(request.url.query),
        "content_length": request.headers.get("content-length"),
        "matched_rules": matched_rules,
        "risk_score": risk_score,
        "ml_score": getattr(request.state, 'ml_score', None),
        "ml_reason": getattr(request.state, 'ml_reason', None),
        "behaviour_score": getattr(request.state, 'behaviour_score', None),
        "decision": decision,
        "status_code": status_code,
        "policy_revision": getattr(request.state, 'policy_revision', None),
        "policy_mode": policy.mode,
        "enforcement": "waf" if decision == 'blocked' else "upstream",
    }
    with log_path.open("a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(record, ensure_ascii=False) + "\n")
