"""Exercise SAML account selection through real HTTP and flow executor requests."""

from base64 import b64decode, b64encode
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from http import HTTPStatus
from threading import Barrier
from unittest.mock import patch
from urllib.parse import urlencode, urlsplit

from defusedxml import ElementTree
from django.conf import settings
from django.db import connections
from django.test import Client, TransactionTestCase
from django.urls import reverse
from django.utils.timezone import now

from authentik.common.saml.parsers.verify import verify_enveloped_signature
from authentik.core.models import Application, AuthenticatedSession, Group
from authentik.core.tests.utils import (
    create_test_brand,
    create_test_cert,
    create_test_flow,
    create_test_session,
    create_test_user,
)
from authentik.events.models import Event, EventAction
from authentik.flows.models import FlowDesignation, FlowStageBinding
from authentik.flows.tests import FlowTestCase
from authentik.lib.generators import generate_id
from authentik.policies.dummy.models import DummyPolicy
from authentik.policies.models import PolicyBinding
from authentik.providers.saml.api.providers import SAMLProviderSerializer
from authentik.providers.saml.models import SAMLAccountSelection, SAMLProvider, SAMLSession
from authentik.providers.saml.tests.test_sessionless_slo import FORMAT, LogoutFixtures
from authentik.providers.saml.utils.encoding import deflate_and_base64_encode
from authentik.providers.saml.utils.time import get_time_string
from authentik.stages.authenticator_email.models import AuthenticatorEmailStage, EmailDevice
from authentik.stages.authenticator_static.models import StaticDevice, StaticToken
from authentik.stages.authenticator_validate.models import AuthenticatorValidateStage
from authentik.stages.consent.models import ConsentStage
from authentik.stages.consent.stage import PLAN_CONTEXT_CONSENT_TOKEN
from authentik.stages.identification.models import IdentificationStage
from authentik.stages.password import BACKEND_INBUILT
from authentik.stages.password.models import PasswordStage
from authentik.stages.user_login.models import UserLoginStage
from authentik.stages.user_logout.models import UserLogoutStage


class SelectionFixture:
    def setUp(self):
        self.flow = create_test_flow(FlowDesignation.AUTHENTICATION)
        self.brand = create_test_brand(flow_user_switch=self.flow)
        self.a = create_test_user()
        self.b = create_test_user()
        self.login = UserLoginStage.objects.create(name="login")
        self.mfa = AuthenticatorValidateStage.objects.create(
            name="validate", not_configured_action="deny", device_classes=["static"]
        )
        for i, stage in enumerate(
            (
                IdentificationStage.objects.create(name="identify", user_fields=["username"]),
                PasswordStage.objects.create(name="pw", backends=[BACKEND_INBUILT]),
                self.mfa,
                self.login,
            )
        ):
            FlowStageBinding.objects.create(target=self.flow, order=i, stage=stage)
        self.provider = SAMLProvider.objects.create(
            name="Microsoft",
            authorization_flow=create_test_flow(FlowDesignation.AUTHORIZATION),
            authentication_flow=self.flow,
            account_selection=True,
            acs_url="https://sp.example/consume",
            sp_binding="post",
        )
        self.app = Application.objects.create(
            slug="selection", name="Test application", provider=self.provider
        )
        self.url = reverse(
            "authentik_providers_saml:base", kwargs={"application_slug": self.app.slug}
        )
        self.client.force_login(self.a)
        self.client.get(reverse("authentik_api:user-me"))

    def start(self, flags="", post=False, request_id=None, **extra):
        xml = (
            '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
            f'Version="2.0" ID="_{request_id or generate_id()}" {flags}/>'
        )
        data = {
            "RelayState": "space + &",
            "SAMLRequest": (
                b64encode(xml.encode()).decode() if post else deflate_and_base64_encode(xml)
            ),
        }
        return (
            self.client.post(self.url, data, **extra)
            if post
            else self.client.get(self.url, data, **extra)
        )

    def choose(self, response, choice="continue"):
        if response.status_code == HTTPStatus.SEE_OTHER:
            response = self.client.get(response.url)
        self.assertContains(response, "Use another account")
        return self.client.post(response.context["action"], {"choice": choice})


class TestSelection(SelectionFixture, FlowTestCase):
    def test_continue(self):
        previous = None
        for post in (False, True):
            result = self.choose(self.start(post=post))
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.context_data["attrs"]["RelayState"], "space + &")
            link = SAMLSession.objects.get(provider=self.provider)
            self.assertEqual(link.user, self.a)
            if post:
                self.assertEqual(link.pk, previous)
            previous = link.pk
        self.assertEqual(AuthenticatedSession.objects.count(), 1)

    def test_isolation(self):
        first = self.start()
        self.assertContains(first, "Continue as")
        self.assertEqual(self.start().status_code, 409)
        action = first.context["action"]
        self.assertEqual(Client().post(action, {"choice": "continue"}).status_code, 403)
        self.assertEqual(self.choose(first, "cancel").status_code, 200)
        self.assertEqual(self.choose(first).status_code, 403)
        self.assertFalse(SAMLSession.objects.exists())

    def test_expiry(self):
        first = self.start()
        SAMLAccountSelection.objects.update(expires=now() - timedelta(seconds=1))
        self.assertEqual(self.choose(first).status_code, 403)
        self.assertContains(self.start(), "Use another account")

    def test_passive(self):
        result = self.start('IsPassive="1"')
        self.assertEqual(SAMLSession.objects.get().user, self.a)
        self.assertIn("SAMLResponse", result.context_data["attrs"])
        for flags in ('IsPassive="true" ForceAuthn="1"', 'IsPassive="1"'):
            if "Force" not in flags:
                self.client = Client()
            result = self.start(flags)
            self.assertContains(result, "SAMLResponse")
            xml = ElementTree.fromstring(b64decode(result.context["attrs"]["SAMLResponse"]))
            self.assertIsNone(xml.find("{*}Assertion"))
            self.assertTrue(
                xml.find("{*}Status/{*}StatusCode/{*}StatusCode")
                .get("Value")
                .endswith(":NoPassive")
            )

    def test_flow_eligibility(self):
        for eligible in (self.a, self.b):
            with self.subTest(current_allowed=eligible == self.a):
                binding = PolicyBinding.objects.create(target=self.flow, order=0, user=eligible)
                self.assertEqual(self.start().status_code, 403)
                self.assertEqual(self.start('ForceAuthn="true"').status_code, 403)
                self.assertFalse(SAMLAccountSelection.objects.exists())
                binding.delete()
        self.assertEqual(AuthenticatedSession.objects.get().user, self.a)
        self.assertFalse(SAMLSession.objects.exists())

    def test_stage_policy_added_after_choice(self):
        first = self.start()
        target = FlowStageBinding.objects.get(target=self.flow, stage=self.mfa)
        PolicyBinding.objects.create(target=target, order=0, user=self.a)
        self.assertEqual(self.choose(first, "another").status_code, 403)
        self.assertFalse(SAMLSession.objects.exists())

    def test_original_account_policy_added_during_login(self):
        self.choose(self.start())
        previous = SAMLSession.objects.get()
        url = self.executor(self.choose(self.start(), "another"))
        PolicyBinding.objects.create(target=self.flow, order=0, user=self.a)
        result = self.credentials(url, self.b)
        self.assertEqual(result.status_code, 403)
        self.assertEqual(AuthenticatedSession.objects.get().user, self.a)
        self.assertEqual(SAMLSession.objects.get().pk, previous.pk)
        self.assertTrue(previous.session.is_current)

    def test_incompatible(self):
        self.login.terminate_other_sessions = True
        self.login.save()
        self.assertEqual(self.start().status_code, 403)
        self.assertFalse(SAMLSession.objects.exists())

    def executor(self, redirect):
        self.assertEqual(redirect.status_code, 302)
        return (
            reverse("authentik_api:flow-executor", kwargs={"flow_slug": self.flow.slug})
            + "?"
            + urlencode({"query": urlsplit(redirect.url).query})
        )

    def submit(self, url, stage, **data):
        return self.client.post(
            url,
            {"component": "ak-stage-" + stage, **data},
            content_type="application/json",
            follow=True,
        )

    def credentials(self, url, user):
        self.assertStageResponse(self.client.get(url), component="ak-stage-identification")
        self.assertStageResponse(
            self.submit(url, "identification", uid_field=user.username),
            component="ak-stage-password",
        )
        token = generate_id()
        StaticToken.objects.create(device=StaticDevice.objects.create(user=user), token=token)
        self.assertStageResponse(
            self.submit(url, "password", password=user.username),
            component="ak-stage-authenticator-validate",
        )
        return self.submit(url, "authenticator-validate", code=token)

    def conditional(self, admin):
        group = Group.objects.create(name="Require MFA")
        admin.groups.add(group)
        target = FlowStageBinding.objects.get(target=self.flow, stage=self.mfa)
        return PolicyBinding.objects.create(target=target, order=0, group=group)

    def password(self, url, user):
        self.assertStageResponse(self.client.get(url), component="ak-stage-identification")
        self.assertStageResponse(
            self.submit(url, "identification", uid_field=user.username),
            component="ak-stage-password",
        )
        return self.submit(url, "password", password=user.username)

    def test_standard_to_admin(self):
        self.conditional(self.b)
        self.choose(self.start())
        previous = SAMLSession.objects.get()
        url = self.executor(self.choose(self.start(), "another"))
        self.assertEqual(self.start().status_code, 409)
        result = self.credentials(url, self.b)
        self.assertContains(self.client.get(result.json()["to"]), "SAMLResponse")
        previous.refresh_from_db()
        self.assertFalse(previous.session.is_current)
        self.assertTrue(SAMLSession.objects.get(user=self.b).session.is_current)

    def test_admin_to_unenrolled_standard(self):
        self.conditional(self.a)
        self.choose(self.start())
        previous = SAMLSession.objects.get()
        url = self.executor(self.choose(self.start(), "another"))
        result = self.password(url, self.b)
        target = self.assertStageResponse(result, component="xak-flow-redirect")["to"]
        response = self.client.get(target)
        self.assertContains(response, "SAMLResponse")
        xml = b64decode(response.context_data["attrs"]["SAMLResponse"])
        self.assertNotIn(b"MobileTwoFactorContract", xml)
        previous.refresh_from_db()
        self.assertFalse(previous.session.is_current)
        self.assertTrue(SAMLSession.objects.get(user=self.b).session.is_current)

    def test_unenrolled_admin_denied(self):
        self.conditional(self.b)
        result = self.password(self.executor(self.choose(self.start(), "another")), self.b)
        self.assertContains(result, "No (allowed) MFA authenticator configured")
        self.assertEqual(AuthenticatedSession.objects.get().user, self.a)
        self.assertFalse(SAMLSession.objects.exists())

    def test_unlisted_superuser_requires_mfa(self):
        self.conditional(self.a)
        self.b.groups.add(Group.objects.create(name="Root", is_superuser=True))
        result = self.password(self.executor(self.choose(self.start(), "another")), self.b)
        self.assertContains(result, "No (allowed) MFA authenticator configured")
        self.assertFalse(SAMLSession.objects.exists())

    def test_conditional_invalid_credentials(self):
        self.conditional(self.b)
        self.check_bad_credentials()

    def test_conditional_force_and_passive(self):
        self.conditional(self.b)
        self.assertContains(self.start('IsPassive="true"'), "SAMLResponse")
        previous = SAMLSession.objects.get()
        expiry = previous.session.session.expires
        url = self.executor(self.start('ForceAuthn="true"'))
        result = self.password(url, self.a)
        self.assertContains(self.client.get(result.json()["to"]), "SAMLResponse")
        previous.refresh_from_db()
        self.assertEqual(previous.session.session.expires, expiry)
        self.assertEqual(SAMLSession.objects.get().pk, previous.pk)

    def test_promoted_before_resume(self):
        rule = self.conditional(self.a)
        url = self.executor(self.choose(self.start(), "another"))
        result = self.password(url, self.b)
        self.b.groups.add(rule.group)
        self.assertEqual(self.client.get(result.json()["to"]).status_code, 403)
        self.assertFalse(SAMLSession.objects.exists())

    def test_promoted_during_consent(self):
        rule = self.conditional(self.a)
        flow = self.provider.authorization_flow
        FlowStageBinding.objects.create(
            target=flow, stage=ConsentStage.objects.create(name=generate_id()), order=0
        )
        url = self.executor(self.choose(self.start(), "another"))
        result = self.password(url, self.b)
        redirect = self.client.get(result.json()["to"])
        consent = (
            reverse("authentik_api:flow-executor", kwargs={"flow_slug": flow.slug})
            + "?"
            + urlencode({"query": urlsplit(redirect.url).query})
        )
        self.assertStageResponse(self.client.get(consent), component="ak-stage-consent")
        self.b.groups.add(rule.group)
        denied = self.submit(
            consent, "consent", token=self.get_flow_plan().context[PLAN_CONTEXT_CONSENT_TOKEN]
        )
        self.assertEqual(denied.status_code, 403)
        self.assertFalse(SAMLSession.objects.exists())

    def test_standard_still_requires_authorization(self):
        self.conditional(self.a)
        PolicyBinding.objects.create(target=self.app, order=0, user=self.a)
        result = self.password(self.executor(self.choose(self.start(), "another")), self.b)
        self.assertEqual(self.client.get(result.json()["to"]).status_code, 403)
        self.assertFalse(SAMLSession.objects.exists())

    def test_inherited_group_requires_mfa(self):
        rule = self.conditional(self.a)
        child = Group.objects.create(name="Delegated administrators")
        child.parents.add(rule.group)
        self.b.groups.add(child)
        result = self.password(self.executor(self.choose(self.start(), "another")), self.b)
        self.assertContains(result, "No (allowed) MFA authenticator configured")
        self.assertFalse(SAMLSession.objects.exists())

    def test_selected_admin_email(self):
        self.conditional(self.b)
        self.mfa.device_classes = ["email"]
        self.mfa.save()
        stage = AuthenticatorEmailStage.objects.create(name=generate_id(), use_global_settings=True)
        device = EmailDevice.objects.create(
            user=self.b, confirmed=True, stage=stage, email=self.b.email
        )
        url = self.executor(self.choose(self.start(), "another"))
        challenge = self.assertStageResponse(
            self.password(url, self.b), component="ak-stage-authenticator-validate"
        )
        selected = challenge["device_challenges"][0]
        self.assertEqual(selected["device_class"], "email")
        self.assertEqual(selected["device_uid"], str(device.pk))
        with patch.object(AuthenticatorEmailStage, "send") as send:
            self.submit(url, "authenticator-validate", selected_challenge=selected)
            send.assert_called_once_with(device)
        device.refresh_from_db()
        self.assertFalse(SAMLSession.objects.exists())
        result = self.submit(url, "authenticator-validate", code=device.token)
        self.assertContains(self.client.get(result.json()["to"]), "SAMLResponse")
        self.assertEqual(SAMLSession.objects.get().user, self.b)

    def test_method_removed_during_challenge(self):
        self.conditional(self.b)
        token = generate_id()
        StaticToken.objects.create(device=StaticDevice.objects.create(user=self.b), token=token)
        url = self.executor(self.choose(self.start(), "another"))
        self.assertStageResponse(
            self.password(url, self.b), component="ak-stage-authenticator-validate"
        )
        self.mfa.device_classes = ["email"]
        self.mfa.save()
        result = self.submit(url, "authenticator-validate", code=token)
        self.assertNotContains(result, "SAMLResponse")
        self.assertEqual(AuthenticatedSession.objects.get().user, self.a)
        self.assertFalse(SAMLSession.objects.exists())

    def test_method_removed_before_resume(self):
        self.conditional(self.b)
        result = self.credentials(self.executor(self.choose(self.start(), "another")), self.b)
        self.mfa.device_classes = ["email"]
        self.mfa.save()
        self.assertEqual(self.client.get(result.json()["to"]).status_code, 403)
        self.assertFalse(SAMLSession.objects.exists())

    def test_admin_force_authn(self):
        self.conditional(self.a)
        self.choose(self.start())
        original = SAMLSession.objects.get()
        expiry = original.session.session.expires
        url = self.executor(self.start('ForceAuthn="true"'))
        result = self.credentials(url, self.a)
        response = self.client.get(result.json()["to"])
        xml = ElementTree.fromstring(b64decode(response.context_data["attrs"]["SAMLResponse"]))
        self.assertEqual(
            xml.find(".//{*}AuthnStatement").get("SessionIndex"), original.session_index
        )
        self.assertEqual(SAMLSession.objects.get().pk, original.pk)
        self.assertEqual(AuthenticatedSession.objects.get().session.expires, expiry)
        self.assertEqual(AuthenticatedSession.objects.get().user, self.a)

    def test_group_rule_changed_during_login(self):
        rule = self.conditional(self.a)
        url = self.executor(self.choose(self.start(), "another"))
        rule.delete()
        self.assertEqual(self.password(url, self.b).status_code, 403)
        self.assertEqual(AuthenticatedSession.objects.get().user, self.a)
        self.assertFalse(SAMLSession.objects.exists())

    def test_conditional_provider_validation(self):
        rule = self.conditional(self.a)

        def serializer():
            return SAMLProviderSerializer(
                self.provider, data={"account_selection": True}, partial=True
            )

        allowed = serializer()
        self.assertTrue(allowed.is_valid(), allowed.errors)
        rule.negate = True
        rule.save()
        denied = serializer()
        self.assertFalse(denied.is_valid())
        self.assertIn("authentication_flow", denied.errors)

    def test_mfa_removed_while_challenged(self):
        rule = self.conditional(self.b)
        url = self.executor(self.choose(self.start(), "another"))
        token = generate_id()
        StaticToken.objects.create(device=StaticDevice.objects.create(user=self.b), token=token)
        self.assertStageResponse(
            self.password(url, self.b), component="ak-stage-authenticator-validate"
        )
        self.b.groups.remove(rule.group)
        result = self.submit(url, "authenticator-validate", code=token)
        self.assertNotContains(result, "SAMLResponse")
        self.assertEqual(AuthenticatedSession.objects.get().user, self.a)
        self.assertFalse(SAMLSession.objects.exists())

    def test_unsupported_conditional_rules(self):
        rule = self.conditional(self.a)
        for attr in ("negate", "dry_run", "enabled"):
            with self.subTest(attr=attr):
                setattr(rule, attr, attr != "enabled")
                rule.save()
                self.assertEqual(self.start().status_code, 403)
                setattr(rule, attr, attr == "enabled")
        rule.save()
        target = FlowStageBinding.objects.get(target=self.flow, stage=self.mfa)
        target.evaluate_on_plan = True
        target.save()
        self.assertEqual(self.start().status_code, 403)
        self.assertFalse(SAMLAccountSelection.objects.exists())

    def test_new_account(self):
        self.choose(self.start())
        old = SAMLSession.objects.get()
        url = self.executor(self.choose(self.start(post=True), "another"))
        self.assertEqual(self.client.get(url.split("?")[0]).status_code, 403)
        result = self.credentials(url, self.b)
        target = self.assertStageResponse(result, component="xak-flow-redirect")["to"]
        self.assertContains(self.client.get(target), "SAMLResponse")
        self.assertEqual(self.client.get(target).status_code, 403)
        old.refresh_from_db()
        self.assertFalse(old.session.is_current)
        self.assertTrue(SAMLSession.objects.get(user=self.b).session.is_current)
        self.assertEqual(AuthenticatedSession.objects.count(), 2)

    def test_inactive(self):
        existing = create_test_session(
            self.b,
            AuthenticatedSession.objects.get(user=self.a).user_switching_session_id,
            is_current=False,
        )
        url = self.executor(self.choose(self.start(), "another"))
        result = self.credentials(url, self.b)
        self.assertContains(result, "already signed in")
        existing.refresh_from_db()
        self.assertFalse(existing.is_current)
        self.assertTrue(AuthenticatedSession.objects.get(user=self.a).is_current)
        self.assertFalse(SAMLSession.objects.exists())

    def test_force_browser_close(self):
        session = self.client.session
        session.set_expiry(0)
        session.save()
        expiry = AuthenticatedSession.objects.get().session.expires
        result = self.credentials(self.executor(self.start('ForceAuthn="true"')), self.a)
        self.assertContains(self.client.get(result.json()["to"]), "SAMLResponse")
        self.assertEqual(AuthenticatedSession.objects.get().session.expires, expiry)
        cookie = self.client.cookies[settings.SESSION_COOKIE_NAME]
        self.assertFalse(cookie["max-age"])
        self.assertFalse(cookie["expires"])

    def test_force(self):
        self.choose(self.start())
        previous = SAMLSession.objects.get()
        principal = previous.session.uuid
        original_expiry = previous.session.session.expires
        login_count = Event.objects.filter(action=EventAction.LOGIN).count()
        url = self.executor(self.start('ForceAuthn="1"'))
        result = self.credentials(url, self.a)
        res = self.client.get(result.json()["to"])
        self.assertContains(res, "SAMLResponse")
        evidence = Event.objects.get(action=EventAction.FLOW_EXECUTION, context__saml_step_up=True)
        xml = ElementTree.fromstring(b64decode(res.context_data["attrs"]["SAMLResponse"]))
        statement = xml.find(".//{*}AuthnStatement")
        self.assertEqual(statement.get("AuthnInstant"), get_time_string(evidence.created))
        self.assertEqual(statement.get("SessionIndex"), previous.session_index)
        self.assertEqual(Event.objects.filter(action=EventAction.LOGIN).count(), login_count)
        self.assertEqual(AuthenticatedSession.objects.get().uuid, principal)
        self.assertEqual(AuthenticatedSession.objects.get().session.expires, original_expiry)
        previous.refresh_from_db()
        self.assertEqual(SAMLSession.objects.get().pk, previous.pk)
        self.executor(self.start('ForceAuthn="true"'))

    def test_anonymous_authenticates_once(self):
        self.client = Client()
        url = self.executor(self.start(post=True))
        result = self.credentials(url, self.b)
        target = self.assertStageResponse(result, component="xak-flow-redirect")["to"]
        self.assertContains(self.client.get(target), "SAMLResponse")
        self.assertEqual(SAMLSession.objects.get().user, self.b)

    def test_consent(self):
        flow = self.provider.authorization_flow
        FlowStageBinding.objects.create(
            target=flow, stage=ConsentStage.objects.create(name=generate_id()), order=0
        )
        passive = self.start('IsPassive="true"')
        self.assertIn(b"NoPassive", b64decode(passive.context["attrs"]["SAMLResponse"]))
        redirect = self.choose(self.start())
        url = (
            reverse("authentik_api:flow-executor", kwargs={"flow_slug": flow.slug})
            + "?"
            + urlencode({"query": urlsplit(redirect.url).query})
        )
        self.assertStageResponse(self.client.get(url), component="ak-stage-consent")
        self.assertFalse(SAMLSession.objects.exists())
        result = self.submit(
            url, "consent", token=self.get_flow_plan().context[PLAN_CONTEXT_CONSENT_TOKEN]
        )
        self.assertEqual(result.status_code, 200)
        self.assertEqual(SAMLSession.objects.get().user, self.a)

    def test_deny_after_selection(self):
        first = self.start()
        PolicyBinding.objects.create(
            target=self.app,
            order=0,
            policy=DummyPolicy.objects.create(
                name=generate_id(), result=False, wait_min=0, wait_max=1
            ),
        )
        denied = self.choose(first)
        self.assertEqual(denied.status_code, 403)
        self.assertTemplateUsed(denied, "policies/denied.html")
        self.assertFalse(SAMLSession.objects.exists())

    def test_signed_passive_failure(self):
        self.provider.signing_kp = create_test_cert()
        self.provider.sign_response = True
        self.provider.save()
        result = self.start('IsPassive="true" ForceAuthn="true"', post=True)
        xml = b64decode(result.context["attrs"]["SAMLResponse"])
        verify_enveloped_signature(xml, self.provider.signing_kp, "/samlp:Response/ds:Signature")
        self.assertNotIn(b"<saml:Assertion", xml)
        self.assertFalse(SAMLAccountSelection.objects.exists())

    def test_required_signature(self):
        self.provider.verification_kp = create_test_cert()
        self.provider.save()
        for post in (True, False):
            self.assertEqual(self.start(post=post).status_code, 400)
        self.assertFalse(SAMLAccountSelection.objects.exists())

    def test_replay(self):
        self.choose(self.start(request_id="one"))
        self.assertEqual(self.start(request_id="one").status_code, 409)
        self.assertEqual(SAMLSession.objects.count(), 1)

    def test_csrf(self):
        self.client = Client(enforce_csrf_checks=True)
        self.client.force_login(self.a)
        first = self.start()
        self.assertContains(first, self.a.username)
        self.assertEqual(self.choose(first).status_code, 403)
        self.assertFalse(SAMLSession.objects.exists())

        valid = self.client.post(
            first.context["action"],
            {"choice": "continue", "csrfmiddlewaretoken": str(first.context["csrf_token"])},
        )
        self.assertContains(valid, "SAMLResponse")

    def cross_site_chooser(self):
        client = Client(enforce_csrf_checks=True)
        client.cookies = self.client.cookies.copy()
        self.client = client
        redirect = self.start(post=True, secure=True, HTTP_ORIGIN="https://sp.example")
        self.assertEqual(redirect.status_code, HTTPStatus.SEE_OTHER)
        url = redirect["Location"]
        self.assertEqual(
            url,
            reverse(
                "authentik_providers_saml:chooser",
                kwargs={
                    "application_slug": self.app.slug,
                    "token": SAMLAccountSelection.objects.get().pk,
                },
            ),
        )
        self.assertEqual(Client().get(url, secure=True).status_code, 403)
        response = self.client.get(url, secure=True)
        self.assertContains(response, self.a.username)
        self.assertEqual(response["Referrer-Policy"], "same-origin")
        self.assertNotContains(response, "no-referrer")
        self.assertIn("no-store", response["Cache-Control"])
        self.assertEqual(response["X-Frame-Options"], "DENY")
        self.assertContains(self.client.get(url, secure=True), "Use another account")
        self.assertEqual(SAMLAccountSelection.objects.get().state, "choice")
        self.assertFalse(SAMLSession.objects.exists())
        return response

    def submit_choice(self, response, choice):
        action = response.context["action"]
        data = {"choice": choice, "csrfmiddlewaretoken": str(response.context["csrf_token"])}
        origin = "https://testserver"
        for bad in ("null", "https://sp.example"):
            self.assertEqual(
                self.client.post(action, data, secure=True, HTTP_ORIGIN=bad).status_code, 403
            )
        self.assertEqual(
            self.client.post(
                action, {"choice": choice}, secure=True, HTTP_ORIGIN=origin
            ).status_code,
            403,
        )
        self.assertEqual(SAMLAccountSelection.objects.get().state, "choice")
        result = self.client.post(action, data, secure=True, HTTP_ORIGIN=origin)
        self.assertEqual(
            self.client.post(action, data, secure=True, HTTP_ORIGIN=origin).status_code, 403
        )
        self.assertEqual(
            self.client.get(response.request["PATH_INFO"], secure=True).status_code, 403
        )
        return result

    def test_cross_site_continue(self):
        result = self.submit_choice(self.cross_site_chooser(), "continue")
        self.assertContains(result, "SAMLResponse")
        self.assertEqual(result.context_data["attrs"]["RelayState"], "space + &")
        self.assertEqual(SAMLSession.objects.get().user, self.a)

    def test_cross_site_cancel(self):
        original = AuthenticatedSession.objects.get()
        result = self.submit_choice(self.cross_site_chooser(), "cancel")
        self.assertContains(result, "Sign-in cancelled")
        self.assertFalse(SAMLSession.objects.exists())
        self.assertEqual(AuthenticatedSession.objects.get(), original)

    def test_cross_site_another(self):
        result = self.submit_choice(self.cross_site_chooser(), "another")
        url = self.executor(result)
        self.assertEqual(self.client.get(result.url, secure=True).status_code, 200)
        self.assertEqual(Client().get(url, secure=True).status_code, 403)
        self.assertStageResponse(
            self.client.get(url, secure=True), component="ak-stage-identification"
        )
        self.assertFalse(SAMLSession.objects.exists())

    def test_chooser_get_expired(self):
        response = self.cross_site_chooser()
        SAMLAccountSelection.objects.update(expires=now() - timedelta(seconds=1))
        self.assertEqual(
            self.client.get(response.request["PATH_INFO"], secure=True).status_code, 403
        )
        self.assertFalse(SAMLSession.objects.exists())

    def test_injected_next(self):
        url = self.executor(self.choose(self.start(), "another"))
        self.assertEqual(self.client.get(url + "%26next%3D%2F").status_code, 403)
        self.assertFalse(SAMLSession.objects.exists())

    def test_bad_password_and_mfa(self):
        self.check_bad_credentials()

    def check_bad_credentials(self):
        url = self.executor(self.choose(self.start(), "another"))
        self.client.get(url)
        self.submit(url, "identification", uid_field=self.b.username)
        StaticToken.objects.create(
            device=StaticDevice.objects.create(user=self.b), token=generate_id()
        )
        self.assertStageResponse(
            self.submit(url, "password", password="incorrect"), component="ak-stage-password"
        )
        self.assertStageResponse(
            self.submit(url, "password", password=self.b.username),
            component="ak-stage-authenticator-validate",
        )
        self.assertStageResponse(
            self.submit(url, "authenticator-validate", code="incorrect"),
            component="ak-stage-authenticator-validate",
        )
        self.assertEqual(AuthenticatedSession.objects.get().user, self.a)
        self.assertFalse(SAMLSession.objects.exists())

    def test_revocation_before_resume(self):
        url = self.executor(self.choose(self.start(), "another"))
        result = self.credentials(url, self.b)
        AuthenticatedSession.objects.get(user=self.b).delete()
        self.assertEqual(self.client.get(result.json()["to"]).status_code, 403)
        self.assertFalse(SAMLSession.objects.exists())
        self.assertEqual(AuthenticatedSession.objects.get().user, self.a)

    def test_signed_logout_of_inactive_account(self):
        self.signer = create_test_cert()
        invalidation = create_test_flow(FlowDesignation.INVALIDATION)
        FlowStageBinding.objects.create(
            target=invalidation, stage=UserLogoutStage.objects.create(name="logout"), order=0
        )
        self.provider.invalidation_flow = invalidation
        self.provider.default_name_id_policy = FORMAT
        self.provider.allow_sessionless_slo = True
        self.provider.slo_destination = "https://testserver" + self.url
        self.provider.audience = "urn:test:sp"
        self.provider.save()
        self.provider.slo_verification_certificates.add(self.signer)
        self.choose(self.start())
        old = SAMLSession.objects.get(user=self.a)
        result = self.credentials(self.executor(self.choose(self.start(), "another")), self.b)
        self.assertContains(self.client.get(result.json()["to"]), "SAMLResponse")
        logout = LogoutFixtures.url(
            self,
            index=old.session_index,
            subject=old.name_id,
            path=self.url,
            dest=self.provider.slo_destination,
        )
        blocked = Client()
        self.assertEqual(blocked.get(logout, secure=True).status_code, 204)
        self.assertEqual(blocked.get(logout, secure=True).status_code, 400)
        self.assertEqual(SAMLSession.objects.get().user, self.b)
        self.assertTrue(AuthenticatedSession.objects.get().is_current)

    def test_only_new_account_permitted(self):
        PolicyBinding.objects.create(target=self.app, order=0, user=self.b)
        result = self.credentials(self.executor(self.choose(self.start(), "another")), self.b)
        self.assertContains(self.client.get(result.json()["to"]), "SAMLResponse")
        self.assertEqual(SAMLSession.objects.get().user, self.b)

    def test_new_account_denied(self):
        PolicyBinding.objects.create(target=self.app, order=0, user=self.a)
        result = self.credentials(self.executor(self.choose(self.start(), "another")), self.b)
        self.assertEqual(self.client.get(result.json()["to"]).status_code, 403)
        self.assertFalse(SAMLSession.objects.exists())

    def test_disabled_switching(self):
        self.brand.flow_user_switch = None
        self.brand.save()
        self.assertEqual(self.start().status_code, 403)
        self.assertFalse(SAMLAccountSelection.objects.exists())

    def test_settings_change(self):
        first = self.start()
        self.provider.account_selection = False
        self.provider.save()
        self.assertEqual(self.choose(first).status_code, 403)
        self.assertContains(self.start(), "SAMLResponse")

    def test_wrong_application(self):
        first = self.start()
        self.assertEqual(
            self.client.post(
                first.context["action"].replace("/selection/", "/unrelated/"),
                {"choice": "continue"},
            ).status_code,
            403,
        )
        self.assertFalse(SAMLSession.objects.exists())

    def test_invalid_boolean(self):
        self.assertEqual(self.start('IsPassive="unknown"').status_code, 400)
        self.assertFalse(SAMLAccountSelection.objects.exists())


class TestConcurrentSelection(SelectionFixture, TransactionTestCase):
    def test_single_consumption(self):
        first = self.start()
        path = first.context["action"]
        barrier = Barrier(2, timeout=15)

        def submit():
            try:
                other = Client()
                other.cookies.update(self.client.cookies)
                barrier.wait()
                return other.post(path, {"choice": "continue"}).status_code
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = [pool.submit(submit) for _ in range(2)]
            self.assertCountEqual([f.result(timeout=30) for f in results], [200, 403])
        self.assertEqual(SAMLSession.objects.count(), 1)
