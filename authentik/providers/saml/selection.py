"""Interactive SP sign-in. No user-controlled redirect or identity is accepted."""

from dataclasses import asdict
from datetime import timedelta
from hashlib import sha256
from json import dumps
from urllib.parse import urlencode

from django.core.exceptions import PermissionDenied
from django.core.serializers.json import DjangoJSONEncoder
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import HttpResponse, HttpResponseBadRequest, QueryDict
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.timezone import now
from django.utils.translation import gettext as _
from django.views.decorators.cache import never_cache
from django.views.decorators.clickjacking import xframe_options_deny
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_GET, require_http_methods

from authentik.core import user_switching
from authentik.core.middleware import SESSION_KEY_IMPERSONATE_USER
from authentik.core.models import AuthenticatedSession, UserSwitchingSession
from authentik.events.models import Event, EventAction
from authentik.flows.exceptions import EmptyFlowException, FlowNonApplicableException
from authentik.flows.markers import StageMarker
from authentik.flows.models import (
    FlowAuthenticationRequirement,
    FlowDesignation,
    FlowStageBinding,
    InvalidResponseAction,
    NotConfiguredAction,
)
from authentik.flows.planner import (
    PLAN_CONTEXT_APPLICATION,
    PLAN_CONTEXT_PENDING_USER,
    PLAN_CONTEXT_REDIRECT,
    PLAN_CONTEXT_USER_SWITCH_ADD_USER,
    FlowPlanner,
)
from authentik.lib.utils.time import timedelta_from_string
from authentik.policies.models import PolicyBinding, PolicyEngineMode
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


def validation_settings(binding):
    """Bind the cached stage to the method restrictions in effect at sign-in."""
    stage = binding.stage
    settings = {f.attname: f.value_from_object(stage) for f in stage._meta.local_fields}
    settings["binding"] = binding.pk
    settings["allowed_types"] = list(
        stage.webauthn_allowed_device_types.order_by("pk").values_list("pk", flat=True)
    )
    return digest(dumps(settings, cls=DjangoJSONEncoder, sort_keys=True))


def mfa_policy(flow) -> dict | None:
    """None rejects the configuration. An empty group list requires MFA for everyone."""
    if not flow or flow.designation != FlowDesignation.AUTHENTICATION:
        return None
    bindings = list(FlowStageBinding.objects.filter(target=flow).order_by("order"))
    stages = [b.stage for b in bindings]
    if (
        flow.authentication != FlowAuthenticationRequirement.NONE
        or any(b.invalid_response_action != InvalidResponseAction.RETRY for b in bindings)
        or [type(s) for s in stages] != REQUIRED
        or stages[0].password_stage_id
        or stages[0].webauthn_stage_id
        or stages[0].passwordless_flow_id
        or stages[0].sources.exists()
        or stages[2].not_configured_action != NotConfiguredAction.DENY
        or timedelta_from_string(stages[2].last_auth_threshold)
        or stages[3].terminate_other_sessions
    ):
        return None
    # The planner still sees the browser user. Only accept positive group
    # conditions deferred until the pending user has proved their password.
    mfa = bindings[2]
    groups = []
    for rule in PolicyBinding.objects.including_expired().filter(
        target_id__in=[flow.pbm_uuid, *(binding.pbm_uuid for binding in bindings)]
    ):
        if (
            rule.target_id != mfa.pbm_uuid
            or mfa.evaluate_on_plan
            or not mfa.re_evaluate_policies
            or mfa.policy_engine_mode != PolicyEngineMode.MODE_ANY
            or not rule.group_id
            or rule.user_id
            or rule.policy_id
            or not rule.enabled
            or rule.dry_run
            or rule.negate
            or rule.expiring
        ):
            return None
        groups.append(str(rule.group_id))
    return {"groups": sorted(groups), "settings": validation_settings(mfa)}


def compatible(flow):
    return mfa_policy(flow) is not None


def requires_mfa(user, groups):
    # Fresh membership query includes inherited groups and avoids cached
    # is_superuser values on the user serialized in the flow plan.
    return not groups or user.all_groups().filter(Q(is_superuser=True) | Q(pk__in=groups)).exists()


class SelectionMFAMarker(StageMarker):
    """Never fall back to the current browser identity for this decision."""

    def process(self, plan, binding, http_request):
        user = plan.context.get(PLAN_CONTEXT_PENDING_USER)
        if not user or not user.pk or plan.context.get("selection_password") != user.pk:
            raise PermissionDenied
        policy = plan.context["selection_policy"]
        # Compare the cached challenge with the live method restrictions.
        # Group changes are checked under the transaction lock before login.
        live = FlowStageBinding.objects.get(pk=binding.pk)
        if (
            not isinstance(live.stage, AuthenticatorValidateStage)
            or policy["settings"] != validation_settings(live)
            or policy["settings"] != validation_settings(binding)
        ):
            raise PermissionDenied
        required = requires_mfa(user, policy["groups"])
        if plan.context.setdefault("selection_required", required) != required:
            raise PermissionDenied
        return binding if required else None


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
        or row.message.get("mfa_policy") is None
        or row.message["mfa_policy"] != mfa_policy(row.provider.authentication_flow)
        or row.message["brand"] != str(request.brand.pk)
        or row.message["verification"] != str(row.provider.verification_kp_id)
        or row.message["authentication"] != str(row.provider.authentication_flow_id)
        or row.application.provider_id != row.provider_id
        or row.message["acs"] != row.provider.acs_url
        or row.principal != principal(request)
    ):
        raise PermissionDenied
    if row.message.get("password_only") and requires_mfa(
        request.user, row.message["mfa_policy"]["groups"]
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
    policy = mfa_policy(provider.authentication_flow)
    if not request.brand.flow_user_switch_id or policy is None:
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
                    "mfa_policy": policy,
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
    if request.method == "POST":
        # Leave the cross-site SAML POST behind. Reloading the chooser must
        # never resubmit the AuthnRequest or create another transaction.
        response = redirect(
            "authentik_providers_saml:chooser", application_slug=row.application.slug, token=row.pk
        )
        response.status_code = 303
        return response
    return render_chooser(request, row)


def render_chooser(request, row):
    response = render(
        request, "if/saml_select.html", {"action": endpoint(row), "application": row.application}
    )
    # no-referrer makes browsers serialize the Origin of form POSTs as null.
    response["Referrer-Policy"] = "same-origin"
    return response


@never_cache
@xframe_options_deny
@require_GET
@transaction.atomic
def chooser(request, application_slug, token):
    row = locked(request, token, "choice")
    if row.application.slug != application_slug or not row.principal:
        raise PermissionDenied
    return render_chooser(request, row)


def authenticate(request, row):
    flow = row.provider.authentication_flow
    if not request.brand.flow_user_switch_id or row.message["mfa_policy"] != mfa_policy(flow):
        raise PermissionDenied
    context = {
        KEY: str(row.pk),
        "selection_policy": row.message["mfa_policy"],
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
    plan.markers[2] = SelectionMFAMarker()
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
    user = context.get(PLAN_CONTEXT_PENDING_USER)
    flow = row.provider.authentication_flow
    if (
        row.flow_id != flow.pk
        or stage.executor.flow.pk != flow.pk
        or not user
        or not user.is_active
        or context.get("selection_password") != user.pk
        or context.get("selection_policy") != row.message["mfa_policy"]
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
    required = requires_mfa(user, row.message["mfa_policy"]["groups"])
    if context.get("selection_required") is not required or (
        required and context.get("selection_mfa") != user.pk
    ):
        raise PermissionDenied
    row.message["password_only"] = not required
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
    # Authorization can run external policies. Recheck the selected identity
    # after they return, immediately before building the assertion.
    if row.message["mfa_policy"] != mfa_policy(row.provider.authentication_flow) or (
        row.message.get("password_only")
        and requires_mfa(request.user, row.message["mfa_policy"]["groups"])
    ):
        raise PermissionDenied
    response = stage.issue_response(request, evidence)
    finish(row)
    return response
