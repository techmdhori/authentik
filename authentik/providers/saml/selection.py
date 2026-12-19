"""Interactive SP sign-in. No user-controlled redirect or identity is accepted."""

from dataclasses import asdict
from datetime import timedelta
from hashlib import sha256
from urllib.parse import urlencode

from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, transaction
from django.http import HttpResponse, HttpResponseBadRequest, QueryDict
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.timezone import now
from django.utils.translation import gettext as _
from django.views.decorators.cache import never_cache
from django.views.decorators.clickjacking import xframe_options_deny
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_http_methods

from authentik.core import user_switching
from authentik.core.middleware import SESSION_KEY_IMPERSONATE_USER
from authentik.core.models import AuthenticatedSession, UserSwitchingSession
from authentik.events.models import Event, EventAction
from authentik.flows.exceptions import EmptyFlowException, FlowNonApplicableException
from authentik.flows.models import (
    FlowAuthenticationRequirement,
    FlowDesignation,
    FlowStageBinding,
    InvalidResponseAction,
    NotConfiguredAction,
)
from authentik.flows.planner import (
    PLAN_CONTEXT_APPLICATION,
    PLAN_CONTEXT_REDIRECT,
    PLAN_CONTEXT_USER_SWITCH_ADD_USER,
    FlowPlanner,
)
from authentik.lib.utils.time import timedelta_from_string
from authentik.policies.models import PolicyBinding
from authentik.providers.saml.models import SAMLAccountSelection, SAMLBindings
from authentik.providers.saml.processors.assertion import AssertionProcessor
from authentik.providers.saml.processors.authn_request_parser import AuthNRequest
from authentik.providers.saml.utils.encoding import deflate_and_base64_encode, nice64
from authentik.providers.saml.views.flows import PLAN_CONTEXT_SAML_AUTH_N_REQUEST
from authentik.providers.saml.views.sso import SAMLSSOView
from authentik.stages.authenticator_validate.models import AuthenticatorValidateStage
from authentik.stages.identification.models import IdentificationStage
from authentik.stages.password.models import PasswordStage
from authentik.stages.password.stage import PLAN_CONTEXT_METHOD, PLAN_CONTEXT_METHOD_ARGS
from authentik.stages.user_login.models import UserLoginStage

KEY = "saml_selection"
TTL = timedelta(minutes=10)
REQUIRED = [IdentificationStage, PasswordStage, AuthenticatorValidateStage, UserLoginStage]


def digest(value):
    return sha256(value.encode()).hexdigest()


def compatible(flow):
    """Phase 1 only supports a dedicated local password + MFA flow."""
    if not flow or flow.designation != FlowDesignation.AUTHENTICATION:
        return False
    bindings = list(FlowStageBinding.objects.filter(target=flow).order_by("order"))
    if flow.authentication != FlowAuthenticationRequirement.NONE or any(
        b.invalid_response_action != InvalidResponseAction.RETRY for b in bindings
    ):
        return False
    # Planning runs as the original account before the target is identified.
    # This includes direct user/group bindings, which flow.policies omits.
    if PolicyBinding.objects.filter(
        target_id__in=[flow.pbm_uuid, *(binding.pbm_uuid for binding in bindings)]
    ).exists():
        return False
    stages = [b.stage for b in bindings]
    return (
        [type(s) for s in stages] == REQUIRED
        and not stages[0].password_stage_id
        and not stages[0].webauthn_stage_id
        and not stages[0].passwordless_flow_id
        and not stages[0].sources.exists()
        and stages[2].not_configured_action == NotConfiguredAction.DENY
        and not timedelta_from_string(stages[2].last_auth_threshold)
        and not stages[3].terminate_other_sessions
    )


def passive_failure(view, message):
    provider = view.provider
    xml = AssertionProcessor(provider, view.request, message).passive_failure()
    attrs = {}
    if message.relay_state is not None:
        attrs["RelayState"] = message.relay_state
    if provider.sp_binding == SAMLBindings.REDIRECT:
        attrs["SAMLResponse"] = deflate_and_base64_encode(xml)
        separator = "&" if "?" in provider.acs_url else "?"
        return redirect(provider.acs_url + separator + urlencode(attrs))
    attrs["SAMLResponse"] = nice64(xml)
    return render(
        view.request, "if/saml_form_post.html", {"redirect_uri": provider.acs_url, "attrs": attrs}
    )


def principal(request):
    if SESSION_KEY_IMPERSONATE_USER in request.session:
        raise PermissionDenied
    if not request.user.is_authenticated:
        return None
    # Match native activate_session lock order and keep this identity current
    # through assertion issuance, including silent authorization.
    if (
        not UserSwitchingSession.objects.select_for_update()
        .filter(pk=request.user_switching_token, current_session_id=request.session.session_key)
        .exists()
    ):
        raise PermissionDenied
    row = (
        AuthenticatedSession.objects.select_for_update()
        .filter(
            session_id=request.session.session_key,
            user=request.user,
            user__is_active=True,
            session__expires__gt=now(),
        )
        .first()
    )
    if not row or row.user_switching_session_id != request.user_switching_token:
        raise PermissionDenied
    request.session.preserve_login_expiry()
    return row.uuid


def locked(request, token, state):
    row = (
        SAMLAccountSelection.objects.select_for_update()
        .filter(pk=token, expires__gt=now(), state=state)
        .first()
    )
    if (
        not row
        or not request.user_switching_token
        or row.owner != digest(request.user_switching_token)
        or row.session_digest != digest(request.session.session_key or "")
        or not request.brand.flow_user_switch_id
        or not row.provider.account_selection
        or not compatible(row.provider.authentication_flow)
        or row.message["brand"] != str(request.brand.pk)
        or row.message["verification"] != str(row.provider.verification_kp_id)
        or row.message["authentication"] != str(row.provider.authentication_flow_id)
        or row.application.provider_id != row.provider_id
        or row.message["acs"] != row.provider.acs_url
        or row.principal != principal(request)
    ):
        raise PermissionDenied
    return row


def finish(row):
    row.owner = None
    row.state = "done"
    row.message = {}
    row.save()


def endpoint(row):
    return reverse(
        "authentik_providers_saml:select",
        kwargs={"application_slug": row.application.slug, "token": row.pk},
    )


def flow_query(request, row):
    # Never copy an SP-supplied next, flow token or raw SAML payload into the executor.
    request.GET = QueryDict(urlencode({KEY: str(row.pk)}))


@never_cache
@xframe_options_deny
@transaction.atomic
def begin(request, view):
    error = view.check_saml_request()
    if error:
        return error
    message = view.plan_context[PLAN_CONTEXT_SAML_AUTH_N_REQUEST]
    provider = view.provider
    if message.is_passive and (
        message.force_authn
        or not request.user.is_authenticated
        or view.continuous_login_hold_required()
    ):
        return passive_failure(view, message)
    if not request.brand.flow_user_switch_id or not compatible(provider.authentication_flow):
        raise PermissionDenied
    if not request.session.session_key:
        request.session.create()
    user_switching.reconcile_session(request)
    token = user_switching.ensure_request_token(request)
    if not token:
        raise PermissionDenied
    owner = digest(token)
    request_digest = digest(f"{provider.pk}:{message.id}")
    # Expired rows can remain until the housekeeping task runs.
    SAMLAccountSelection.objects.including_expired().filter(owner=owner, expires__lte=now()).update(
        owner=None
    )
    try:
        with transaction.atomic():
            row = SAMLAccountSelection.objects.create(
                provider=provider,
                application=view.application,
                request_digest=request_digest,
                session_digest=digest(request.session.session_key),
                owner=owner,
                principal=principal(request),
                expires=now() + TTL,
                message={
                    "acs": provider.acs_url,
                    "request": asdict(message),
                    "brand": str(request.brand.pk),
                    "verification": str(provider.verification_kp_id),
                    "authentication": str(provider.authentication_flow_id),
                },
            )
    except IntegrityError:
        if message.is_passive:
            return passive_failure(view, message)
        return HttpResponse(
            _("A sign-in is already pending or this request was already used."), status=409
        )
    if message.is_passive:
        return authorize(request, row)
    if not row.principal or message.force_authn:
        return authenticate(request, row)
    return render(
        request, "if/saml_select.html", {"action": endpoint(row), "application": row.application}
    )


def authenticate(request, row):
    flow = row.provider.authentication_flow
    if not request.brand.flow_user_switch_id or not compatible(flow):
        raise PermissionDenied
    context = {
        KEY: str(row.pk),
        PLAN_CONTEXT_APPLICATION: row.application,
        PLAN_CONTEXT_REDIRECT: endpoint(row),
    }
    if row.principal:
        context[PLAN_CONTEXT_USER_SWITCH_ADD_USER] = True
    flow_query(request, row)
    planner = FlowPlanner(flow)
    planner.use_cache = False
    try:
        plan = planner.plan(request, context)
    except (FlowNonApplicableException, EmptyFlowException) as exc:
        raise PermissionDenied from exc
    if [type(b.stage) for b in plan.bindings] != REQUIRED:
        raise PermissionDenied
    row.state = "login"
    row.flow_id = flow.pk
    row.save()
    return plan.to_redirect(request, flow)


@never_cache
@xframe_options_deny
@require_http_methods(["GET", "POST"])
@csrf_protect
@transaction.atomic
def resume(request, application_slug, token):
    row = locked(request, token, "choice" if request.method == "POST" else "verified")
    if row.application.slug != application_slug or not row.principal:
        raise PermissionDenied
    if request.method == "POST":
        action = request.POST.get("choice")
        if action == "cancel":
            finish(row)
            return HttpResponse(_("Sign-in cancelled."))
        if action == "another":
            return authenticate(request, row)
        if action != "continue":
            return HttpResponseBadRequest()
    return authorize(request, row)


def authorize(request, row):
    view = SAMLSSOView()
    view.setup(request, application_slug=row.application.slug)
    view.provider = row.provider
    view.application = row.application
    message = AuthNRequest(**row.message["request"])
    result = view.user_has_access()
    if not result.passing:
        finish(row)
        response = view.handle_no_permission_authenticated(result)
        response.status_code = 403
        return response
    row.state = "authorize"
    row.flow_id = view.provider.authorization_flow_id
    row.save()
    view.plan_context = {KEY: str(row.pk), PLAN_CONTEXT_SAML_AUTH_N_REQUEST: message}
    flow_query(request, row)
    return view.authorize(request, selection=True)


@transaction.atomic
def complete_login(stage, request, remember):
    """Guard native Add User before the first session mutation."""
    context = stage.executor.plan.context
    row = locked(request, context[KEY], "login")
    user = context.get("pending_user")
    flow = row.provider.authentication_flow
    if (
        row.flow_id != flow.pk
        or stage.executor.flow.pk != flow.pk
        or not user
        or not user.is_active
        or context.get("selection_password") != user.pk
        or context.get("selection_mfa") != user.pk
        or stage.executor.current_stage.terminate_other_sessions
        or (row.principal and not context.get(PLAN_CONTEXT_USER_SWITCH_ADD_USER))
    ):
        raise PermissionDenied
    group = UserSwitchingSession.objects.select_for_update().get(pk=request.user_switching_token)
    if group.current_session_id and group.current_session_id != request.session.session_key:
        raise PermissionDenied
    if (
        user_switching.live_sessions(group.pk)
        .filter(user=user)
        .exclude(session_id=request.session.session_key)
        .exists()
    ):
        finish(row)
        return stage.executor.stage_invalid(
            error_message=_("This account is already signed in. Use a separate browser profile.")
        )
    # Serialize with disablement and check the live account after credential verification.
    if not type(user).objects.select_for_update().filter(pk=user.pk, is_active=True).exists():
        raise PermissionDenied
    if row.principal and user.pk == request.user.pk:
        # A second Django login cycles the key and cascades deletion of the
        # existing SAML links. Scope fresh assurance to this assertion only.
        event = Event.new(
            EventAction.FLOW_EXECUTION,
            flow=flow,
            saml_step_up=True,
            **{
                key: context[key]
                for key in (PLAN_CONTEXT_METHOD, PLAN_CONTEXT_METHOD_ARGS)
                if key in context
            },
        ).from_http(stage.request, user=user)
        row.message["reauthentication"] = str(event.pk)
        response = stage.executor.stage_ok()
    else:
        response = stage.login_pending(request, remember)
    row.principal = principal(stage.request)
    if not row.principal or stage.request.user.pk != user.pk:
        raise PermissionDenied
    row.session_digest = digest(stage.request.session.session_key)
    row.state = "verified"
    row.save()
    return response


@transaction.atomic
def issue(stage, request):
    """Lock the completion until assertion issuance and association refresh finish."""
    context = stage.executor.plan.context
    row = locked(request, context[KEY], "authorize")
    view = SAMLSSOView()
    view.setup(request, application_slug=row.application.slug)
    view.application = row.application
    view.provider = row.provider
    if (
        not row.principal
        or row.flow_id != row.provider.authorization_flow_id
        or context[PLAN_CONTEXT_APPLICATION].pk != row.application_id
        or context[PLAN_CONTEXT_APPLICATION].provider_id != row.provider_id
        or asdict(context[PLAN_CONTEXT_SAML_AUTH_N_REQUEST]) != row.message["request"]
        or not view.user_has_access().passing
    ):
        raise PermissionDenied
    evidence = None
    if event_id := row.message.get("reauthentication"):
        evidence = Event.objects.filter(pk=event_id, action=EventAction.FLOW_EXECUTION).first()
        if not evidence:
            raise PermissionDenied
    response = stage.issue_response(request, evidence)
    finish(row)
    return response
