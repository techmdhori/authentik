"""Provider-authorized HTTP Redirect logout. Never log in or load the target's cookie."""

from base64 import b64decode
from datetime import datetime, timedelta
from hashlib import sha256
from urllib.parse import unquote_plus
from xml.etree.ElementTree import ParseError  # nosec

import xmlsec
from defusedxml import ElementTree
from django.db import transaction
from django.http import HttpResponse, HttpResponseBadRequest, HttpResponseRedirect
from django.utils.html import format_html
from django.utils.timezone import now

from authentik.common.saml.constants import (
    NS_SAML_ASSERTION,
    NS_SAML_PROTOCOL,
    RSA_SHA1,
    RSA_SHA256,
    RSA_SHA384,
    RSA_SHA512,
    SIGN_ALGORITHM_TRANSFORM_MAP,
)
from authentik.common.saml.exceptions import CannotHandleAssertion
from authentik.common.saml.parsers.logout_request import LogoutRequest
from authentik.core.models import AuthenticatedSession
from authentik.crypto.models import KeyType
from authentik.events.models import Event, EventAction
from authentik.flows.models import FlowAuthenticationRequirement, FlowDesignation, FlowStageBinding
from authentik.providers.oauth2.models import OAuth2LogoutMethod, OAuth2SessionLogin
from authentik.providers.saml.models import (
    SAMLBindings,
    SAMLLogoutMethods,
    SAMLLogoutReceipt,
    SAMLSession,
)
from authentik.providers.saml.processors.logout_response_processor import LogoutResponseProcessor
from authentik.providers.saml.utils.encoding import decode_base64_and_inflate
from authentik.stages.user_logout.models import UserLogoutStage

MAX_CERTS = 8
MAX_QUERY = 65536
MAX_ID = 256
WINDOW = timedelta(minutes=5)
SKEW = timedelta(seconds=60)


class Rejected(Exception):
    """Do not expose the reason or the existence of a session to the caller."""


def compatible_flow(flow):
    """Restrict unattended execution to the semantics we implement."""
    if (
        not flow
        or flow.designation != FlowDesignation.INVALIDATION
        or flow.authentication != FlowAuthenticationRequirement.NONE
        or flow.bindings.exists()
    ):
        return False
    stages = list(FlowStageBinding.objects.filter(target=flow)[:2])
    return (
        len(stages) == 1
        and isinstance(stages[0].stage, UserLogoutStage)
        and not stages[0].bindings.exists()
    )


def verify_redirect(request, provider, at):
    """Verify the original percent-encoded octets in SAML Bindings 3.4.4.1 order."""
    raw = request.META["QUERY_STRING"]
    if len(raw) > MAX_QUERY or not raw.isascii():
        raise Rejected
    parts = {}
    for item in raw.split("&"):
        key, sep, value = item.partition("=")
        if (
            not sep
            or key in parts
            or key not in {"SAMLRequest", "Signature", "SigAlg", "RelayState"}
        ):
            raise Rejected
        parts[key] = value
    if not all(parts.get(key) for key in ("SAMLRequest", "Signature", "SigAlg")):
        raise Rejected
    alg = unquote_plus(parts["SigAlg"], errors="strict")
    if alg not in (RSA_SHA256, RSA_SHA384, RSA_SHA512) and not (
        alg == RSA_SHA1 and provider.slo_allow_rsa_sha1
    ):
        raise Rejected
    signed = "&".join(
        f"{key}={parts[key]}" for key in ("SAMLRequest", "RelayState", "SigAlg") if key in parts
    )
    signature = b64decode(unquote_plus(parts["Signature"]), validate=True)
    certificates = list(provider.slo_verification_certificates.all()[: MAX_CERTS + 1])
    if not 1 <= len(certificates) <= MAX_CERTS:
        raise Rejected
    for pair in certificates:
        try:
            if pair.key_type != KeyType.RSA:
                continue
            cert = pair.certificate
            if not cert.not_valid_before_utc <= at < cert.not_valid_after_utc:
                continue
            ctx = xmlsec.SignatureContext()
            ctx.key = xmlsec.Key.from_memory(
                pair.certificate_data, xmlsec.constants.KeyDataFormatCertPem, None
            )
            ctx.verify_binary(signed.encode("ascii"), SIGN_ALGORITHM_TRANSFORM_MAP[alg], signature)
        except xmlsec.Error, ValueError:
            continue
        return unquote_plus(parts["SAMLRequest"]), (
            unquote_plus(parts["RelayState"], errors="strict") if "RelayState" in parts else None
        )
    raise Rejected


def instant(value):
    timestamp = datetime.fromisoformat(value)
    if timestamp.tzinfo is None or "T" not in value:
        raise Rejected
    return timestamp


def validated_request(request, provider, at):
    if (
        request.method != "GET"
        or not provider.slo_destination.startswith("https://")
        or request.build_absolute_uri(request.path) != provider.slo_destination
    ):
        raise Rejected
    payload, relay = verify_redirect(request, provider, at)
    root = ElementTree.fromstring(decode_base64_and_inflate(payload), forbid_dtd=True)
    protocol = f"{{{NS_SAML_PROTOCOL}}}"
    assertion = f"{{{NS_SAML_ASSERTION}}}"
    if (
        root.tag != protocol + "LogoutRequest"
        or root.get("Version") != "2.0"
        or root.get("Destination") != provider.slo_destination
        or not root.get("ID", "").strip()
        or len(root.get("ID")) > MAX_ID
        or [child.tag for child in root]
        != [assertion + "Issuer", assertion + "NameID", protocol + "SessionIndex"]
        or any(len(child) or not (child.text or "").strip() for child in root)
    ):
        raise Rejected
    issuer, name, index = root
    if (
        not provider.audience.strip()
        or issuer.text != provider.audience
        or set(name.attrib) - {"Format"}
        or not name.get("Format")
    ):
        raise Rejected
    issued = instant(root.get("IssueInstant", ""))
    if not at - WINDOW <= issued <= at + SKEW:
        raise Rejected
    if "NotOnOrAfter" in root.attrib and at >= instant(root.get("NotOnOrAfter")):
        raise Rejected
    return LogoutRequest(
        id=root.get("ID"),
        issuer=issuer.text,
        name_id=name.text,
        name_id_format=name.get("Format"),
        session_index=index.text,
        relay_state=relay,
    )


def logout_response(provider, message, issuer, partial):
    if not provider.sls_url:
        return HttpResponse(status=204)
    if not provider.sls_url.startswith("https://"):
        raise Rejected
    processor = LogoutResponseProcessor(
        provider, message, destination=provider.sls_url, issuer=issuer, partial=partial
    )
    if provider.sls_binding == SAMLBindings.REDIRECT:
        return HttpResponseRedirect(processor.get_redirect_url())
    relay = (
        format_html('<input type="hidden" name="RelayState" value="{}">', message.relay_state)
        if message.relay_state is not None
        else ""
    )
    return HttpResponse(
        format_html(
            '<form method="post" action="{}">'
            '<input type="hidden" name="SAMLResponse" value="{}">{}</form>'
            "<script>document.forms[0].submit()</script>",
            provider.sls_url,
            processor.encode_post(),
            relay,
        )
    )


@transaction.atomic
def revoke(provider, message, at):
    digest = sha256(f"{provider.pk}:{message.id}".encode()).hexdigest()
    _, fresh = SAMLLogoutReceipt.objects.get_or_create(
        digest=digest, defaults={"expires": at + WINDOW + SKEW + timedelta(minutes=1)}
    )
    if not fresh or not compatible_flow(provider.invalidation_flow):
        raise Rejected
    try:
        link = SAMLSession.objects.select_for_update().get(
            provider=provider,
            session_index=message.session_index,
            name_id=message.name_id,
            name_id_format=message.name_id_format,
        )
        target = (
            AuthenticatedSession.objects.select_related("session", "user")
            .select_for_update()
            .get(pk=link.session_id, user_id=link.user_id)
        )
    except (
        SAMLSession.DoesNotExist,
        SAMLSession.MultipleObjectsReturned,
        AuthenticatedSession.DoesNotExist,
    ) as exc:
        raise Rejected from exc
    for record in (link, target.session):
        if record.expiring and (not record.expires or record.expires <= now()):
            raise Rejected
    # Remove the requesting participant before the existing backchannel receivers run.
    link.delete()
    # SAML Core 3.7.3.2: only local termination is confirmed here. Even a
    # configured backchannel cannot acknowledge before the transaction commits.
    saml_participants = SAMLSession.objects.filter(session=target)
    oidc_participants = OAuth2SessionLogin.objects.filter(session=target)
    unconfirmed = saml_participants.exists() or oidc_participants.exists()
    browser_logout_pending = (
        saml_participants.exclude(provider__sls_url="")
        .exclude(provider__logout_method=SAMLLogoutMethods.BACKCHANNEL)
        .exists()
        or oidc_participants.filter(provider__logout_method=OAuth2LogoutMethod.FRONTCHANNEL)
        .exclude(provider__logout_uri="")
        .exists()
    )
    response = logout_response(provider, message, link.issuer, unconfirmed)
    Event.new(
        EventAction.LOGOUT,
        provider=provider,
        initiator="saml_sp",
        session_uuid=str(target.uuid),
        browser_logout_pending=browser_logout_pending,
        downstream_logout_unconfirmed=unconfirmed,
    ).set_user(target.user).save()
    target.delete()
    return response


def sessionless_logout(request, provider):
    """An opted-in request must never fall through to ambient cookie-based logout."""
    try:
        at = now()
        message = validated_request(request, provider, at)
        result = revoke(provider, message, at)
    except Rejected, ValueError, ParseError, CannotHandleAssertion:
        Event.new(
            EventAction.SUSPICIOUS_REQUEST, provider=provider, message="Rejected signed SAML logout"
        ).save()
        result = HttpResponseBadRequest()
    result["Cache-Control"] = "no-store"
    result["Referrer-Policy"] = "no-referrer"
    return result
