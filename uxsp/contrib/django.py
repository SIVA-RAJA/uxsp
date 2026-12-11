"""
UXSP Django Framework Integration

Provides 1-line middleware and view decorators for Django applications.

Features:
    - UXSPDjangoMiddleware: Automatic Django request decryption & response encryption.
    - @protect_view / @protect: View-level decorator for targeted endpoint protection.
    - Configurable settings via Django settings.py (UXSP_SERVER_IDENTITY, UXSP_REQUIRE_ENCRYPTION).

Example:
    # in settings.py
    MIDDLEWARE = [
        ...
        'uxsp.contrib.django.UXSPDjangoMiddleware',
    ]

    # in views.py
    from django.http import JsonResponse
    from uxsp.contrib.django import protect_view

    @protect_view()
    def my_api_view(request):
        data = request.uxsp_payload
        return JsonResponse({"status": "ok", "received": data})
"""

from __future__ import annotations

import functools
import json
import logging
from collections.abc import Callable, Sequence
from typing import Any, cast

from uxsp.contrib import resolve_peer_card
from uxsp.core.identity import Identity
from uxsp.secure import (
    Receive,
    SecurePackage,
    Send,
)
from uxsp.secure._context import _GLOBAL_CONTEXT
from uxsp.storage.keystore import KeyStore

try:
    from django.conf import settings
    from django.http import HttpRequest, HttpResponse, JsonResponse
    from django.http.response import HttpResponseBase
except ImportError as err:  # pragma: no cover
    raise ImportError(
        "Django is required to use uxsp.contrib.django. "
        "Install it via 'pip install uxsp[django]'"
    ) from err


from uxsp.transport.http import (
    DEFAULT_UXSP_SELECTED,
    HEADER_SEC_UXSP_SELECTED,
    negotiate_protocol,
)

logger = logging.getLogger(__name__)

class UXSPDjangoMiddleware:
    """
    Django middleware for automatic request decryption, response encryption,
    and Seamless Protocol Negotiation (Automatic Fallback & Upgrade).

    Reads configuration options from Django settings if available    Settings:
        - UXSP_SERVER_IDENTITY: Identity object for this server.
        - UXSP_KEYSTORE: KeyStore instance to look up peer PublicCards.
        - UXSP_FALLBACK: bool, allow unencrypted requests (default: True).
        - UXSP_REQUIRE_ENCRYPTION: bool, legacy shortcut to force strict mode.
        - UXSP_MODE: "hybrid" (default) or "strict".
        - UXSP_MAX_RESPONSE_SIZE: max size in bytes for unchunked responses (default: 16MB).
        - UXSP_MAX_REQUEST_SIZE: max size in bytes for request body (default: 16MB).
        - UXSP_EXCLUDE_PATHS: list of path prefixes to exclude (default: ["/admin/", "/static/"]).

    Security Note:
        Encrypted responses include the 'X-UXSP-Sender' header containing the server's
        public entity_id. This is deliberate and necessary for the UXSP protocol, allowing
        the client to resolve the server's public keys for envelope decryption.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponseBase]) -> None:
        self.get_response = get_response
        self.max_response_size: int = getattr(settings, "UXSP_MAX_RESPONSE_SIZE", 16 * 1024 * 1024)
        self.max_request_size: int = getattr(settings, "UXSP_MAX_REQUEST_SIZE", 16 * 1024 * 1024)
        self.identity: Identity | None = getattr(settings, "UXSP_SERVER_IDENTITY", None)
        self.keystore: KeyStore | None = getattr(settings, "UXSP_KEYSTORE", None)

        req_enc = getattr(settings, "UXSP_REQUIRE_ENCRYPTION", None)
        if req_enc is not None:
            self.fallback = not req_enc
            self.mode = "strict" if req_enc else getattr(settings, "UXSP_MODE", "hybrid")
        else:
            self.fallback = getattr(settings, "UXSP_FALLBACK", True)
            self.mode = getattr(settings, "UXSP_MODE", "hybrid").lower()

        self.require_encryption = not self.fallback or self.mode == "strict"
        self.exclude_paths: Sequence[str] = getattr(settings, "UXSP_EXCLUDE_PATHS", ["/admin/", "/static/"])

    def _get_identity(self) -> Identity:
        if isinstance(self.identity, Identity):
            return self.identity
        return _GLOBAL_CONTEXT.get_identity()

    def __call__(self, request: HttpRequest) -> HttpResponseBase:
        path = request.path
        if any(path.startswith(exc) for exc in self.exclude_paths):
            return self.get_response(request)

        # Initialize UXSP request attributes
        req: Any = request
        req.uxsp_encrypted = False
        req.uxsp_payload = None
        req.uxsp_sender_id = None
        req.uxsp_sender_card = None
        req.uxsp_negotiated = None

        sec_support = request.META.get("HTTP_SEC_UXSP_SUPPORT")
        if sec_support:
            req.uxsp_negotiated = negotiate_protocol(sec_support) or DEFAULT_UXSP_SELECTED

        header_pkg = request.META.get("HTTP_X_UXSP_PACKAGE")
        header_sender = request.META.get("HTTP_X_UXSP_SENDER")
        content_type = request.META.get("CONTENT_TYPE", "")

        content_length = request.META.get("CONTENT_LENGTH")
        if content_length:
            try:
                if int(content_length) > self.max_request_size:
                    return JsonResponse({"error": "Payload Too Large", "detail": f"Request body exceeds maximum size of {self.max_request_size} bytes."}, status=413)
            except (ValueError, TypeError):
                pass

        # Stream body with byte counter to prevent memory exhaustion (OOM) on spoofed or chunked requests
        if hasattr(request, "_body") and request._body is not None:
            body_bytes = request._body
            if len(body_bytes) > self.max_request_size:
                return JsonResponse({"error": "Payload Too Large", "detail": f"Request body exceeds maximum size of {self.max_request_size} bytes."}, status=413)
        else:
            chunks: list[bytes] = []
            total_size = 0
            chunk_size = 64 * 1024
            while True:
                chunk = request.read(chunk_size)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > self.max_request_size:
                    return JsonResponse({"error": "Payload Too Large", "detail": f"Request body exceeds maximum size of {self.max_request_size} bytes."}, status=413)
                chunks.append(chunk)
            body_bytes = b"".join(chunks)
            request._body = body_bytes

        is_uxsp_request = False
        package: SecurePackage | None = None

        content_type_media = content_type.split(";")[0].strip().lower() if content_type else ""
        is_uxsp_ct = content_type_media == "application/uxsp+json"

        if (header_pkg or header_sender or is_uxsp_ct) and (body_bytes and body_bytes.strip().startswith(b"{")):
            try:
                data_dict = json.loads(body_bytes.decode("utf-8"))
                if isinstance(data_dict, dict) and "sender_id" in data_dict and ("envelope" in data_dict or "chunks" in data_dict):
                    try:
                        package = SecurePackage.from_dict(data_dict)
                        is_uxsp_request = True
                    except Exception as e:  # pragma: no cover
                        logger.error("Malformed UXSP request: %s", e, exc_info=True)
                        return JsonResponse({"error": "Malformed UXSP request", "detail": "Invalid UXSP payload."}, status=400)
            except (json.JSONDecodeError, UnicodeDecodeError, KeyError):
                pass

        server_identity = self._get_identity()

        if is_uxsp_request and package is not None:
            sender_id = package.sender_id
            sender_card = resolve_peer_card(self.keystore, sender_id)

            try:
                received_item = Receive(
                    sender=sender_card or sender_id,
                    package=package,
                    receiver=server_identity,
                )

                if isinstance(received_item, bytes):
                    try:
                        parsed_payload = json.loads(received_item.decode("utf-8"))
                    except Exception:
                        parsed_payload = received_item
                else:
                    parsed_payload = received_item

                req.uxsp_encrypted = True
                req.uxsp_payload = parsed_payload
                req.uxsp_sender_id = sender_id
                req.uxsp_sender_card = sender_card

                if isinstance(parsed_payload, (dict, list)):
                    request._body = json.dumps(parsed_payload).encode("utf-8")
                elif isinstance(parsed_payload, bytes):
                    request._body = parsed_payload
                else:
                    request._body = str(parsed_payload).encode("utf-8")
            except Exception as e:
                logger.error("UXSP decryption failed: %s", e, exc_info=True)
                return JsonResponse(
                    {"error": "UXSP Decryption Failed"},
                    status=400,
                )
        elif self.require_encryption:
            return JsonResponse(
                {"error": "UXSP Encryption Required", "detail": "Missing valid SecurePackage body."},
                status=400,
            )

        response = self.get_response(request)

        should_encrypt = getattr(request, "uxsp_encrypted", False) or getattr(request, "uxsp_force_encrypt", False)
        sender_card = getattr(request, "uxsp_sender_card", None)
        selected = getattr(request, "uxsp_negotiated", None) or (
            DEFAULT_UXSP_SELECTED if request.META.get("HTTP_SEC_UXSP_SUPPORT") else None
        )

        if should_encrypt and sender_card is not None:
            from django.http import StreamingHttpResponse
            if getattr(response, "streaming", False):
                stream_resp = cast(Any, response)

                def encrypt_stream():  # type: ignore[no-untyped-def]
                    for chunk in stream_resp.streaming_content:
                        if not chunk:
                            continue  # pragma: no cover
                        out_pkg = Send(
                            receiver=sender_card,
                            item=chunk,
                            sender=server_identity,
                            data_type="binary"
                        )
                        yield out_pkg.to_json().encode("utf-8") + b"\n"

                encrypted_response: HttpResponseBase = StreamingHttpResponse(
                    encrypt_stream(),  # type: ignore[no-untyped-call]
                    status=response.status_code,
                    content_type="application/x-ndjson"
                )
                for k, v in response.items():
                    if k.lower() not in ("content-length", "content-type"):
                        encrypted_response[k] = v
                encrypted_response["X-UXSP-Package"] = "1"
                encrypted_response["X-UXSP-Sender"] = server_identity.entity_id
                encrypted_response["X-UXSP-Recipient"] = getattr(request, "uxsp_sender_id", "") or ""
                encrypted_response["X-UXSP-Version"] = "1"
                if selected:
                    encrypted_response[HEADER_SEC_UXSP_SELECTED] = selected
                return encrypted_response

            content = cast(HttpResponse, response).content
            if len(content) > self.max_response_size:
                raise ValueError(f"Response exceeds max_response_size of {self.max_response_size} bytes. Use StreamingHttpResponse.")
            try:
                resp_obj = json.loads(content.decode("utf-8"))
            except Exception:
                resp_obj = content.decode("utf-8", errors="replace")

            out_pkg = Send(
                receiver=sender_card,
                item=resp_obj,
                sender=server_identity,
            )

            encrypted_response = JsonResponse(out_pkg.to_dict(), status=response.status_code)
            encrypted_response["X-UXSP-Package"] = "1"
            encrypted_response["X-UXSP-Sender"] = server_identity.entity_id
            encrypted_response["X-UXSP-Recipient"] = getattr(request, "uxsp_sender_id", "") or ""
            encrypted_response["X-UXSP-Version"] = "1"
            if selected:
                encrypted_response[HEADER_SEC_UXSP_SELECTED] = selected
            return encrypted_response

        # Attach Sec-UXSP-Selected for unencrypted fallback response if Sec-UXSP-Support was sent
        if selected:
            response[HEADER_SEC_UXSP_SELECTED] = selected

        return response



def protect_view(
    server_identity: Identity | Callable[[], Identity] | None = None,
) -> Callable[[Callable[..., HttpResponseBase]], Callable[..., HttpResponseBase]]:
    """
    View decorator for Django view functions requiring UXSP protection.

    Usage:
        @protect_view()
        def my_view(request):
            data = request.uxsp_payload
            return JsonResponse({"received": data})
    """

    def decorator(view_func: Callable[..., HttpResponseBase]) -> Callable[..., HttpResponseBase]:
        @functools.wraps(view_func)
        def wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseBase:
            if not hasattr(request, "uxsp_encrypted"):
                raise RuntimeError("@protect_view decorator requires UXSPDjangoMiddleware to be installed.")
            if not getattr(request, "uxsp_encrypted", False):
                return JsonResponse({"error": "UXSP Encryption Required"}, status=400)
            cast(Any, request).uxsp_force_encrypt = True
            return view_func(request, *args, **kwargs)

        return wrapper

    return decorator


protect = protect_view
