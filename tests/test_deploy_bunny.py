# ABOUTME: Offline tests for bunny/deploy_bunny.py using a fake Bunny API client.
# ABOUTME: Covers the script-type guard and the cache-bypass Edge Rules it reconciles.

import contextlib
import importlib.util
import io
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_BUNNY_DIR = Path(__file__).resolve().parent.parent / "bunny"
_SPEC = importlib.util.spec_from_file_location("deploy_bunny", _BUNNY_DIR / "deploy_bunny.py")
deploy_bunny = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(deploy_bunny)


class FakeClient:
    def __init__(self, scripts=None, pull_zone=None, variables=None, ignored_pull_zone_fields=(),
                 linked_pull_zones=None):
        self.scripts = scripts or []
        self.pull_zone = pull_zone or {"Id": 7, "Hostnames": [], "EdgeRules": []}
        self.variables = variables or []
        self.calls = []
        self.release = 1
        self.ignored_pull_zone_fields = ignored_pull_zone_fields
        self.linked_pull_zones = [{"Id": 7}] if linked_pull_zones is None else linked_pull_zones

    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        if method == "GET" and path == "/compute/script":
            return {"Items": self.scripts}
        if method == "POST" and path.endswith("/publish"):
            self.release += 1
        if method == "POST" and "/variables/" in path:
            if path.endswith("/add"):
                self.variables.append({**body, "Id": len(self.variables) + 100})
            else:
                next(v for v in self.variables if path.endswith(f"/{v['Id']}")).update(body)
        if method == "POST" and path.endswith("/edgerules/addOrUpdate"):
            self.pull_zone["EdgeRules"].append(body)
        if method == "GET" and path.startswith("/compute/script/"):
            return {
                "Id": 1, "Name": "x", "ScriptType": 2, "CurrentReleaseId": self.release,
                "EdgeScriptVariables": self.variables, "LinkedPullZones": self.linked_pull_zones,
            }
        if method == "POST" and path == "/pullzone/7":
            self.pull_zone.update(
                {key: value for key, value in body.items() if key not in self.ignored_pull_zone_fields}
            )
        if method == "GET" and path.startswith("/pullzone/"):
            return self.pull_zone
        return {}


class DeployBunnyTests(unittest.TestCase):
    def test_adds_and_updates_variables_with_bunny_schema(self):
        client = FakeClient(variables=[{"Id": 9, "Name": "PUBLIC_HOST_OVERRIDE"}])
        deploy_bunny.upsert_env_vars(client, 1, {
            "PUBLIC_HOST_OVERRIDE": "api.divine.video",
            "EVALUATION_LABEL": "test",
        })
        self.assertEqual(client.calls, [
            ("GET", "/compute/script/1", None),
            ("POST", "/compute/script/1/variables/9", {"DefaultValue": "api.divine.video"}),
            ("POST", "/compute/script/1/variables/add", {
                "Name": "EVALUATION_LABEL", "Required": False, "DefaultValue": "test",
            }),
        ])

    def _run(self, client, mode, code=None, extra=()):
        if code is None:
            code = (
                "BunnySDK.net.http.servePullZone().onClientRequest(ctx => ctx.request)"
                if mode == "middleware" else "export default {}"
            )
        with tempfile.NamedTemporaryFile("w", suffix=".js") as bundle:
            bundle.write(code)
            bundle.flush()
            with mock.patch.object(deploy_bunny, "load_api_key", return_value="k"), mock.patch.object(
                deploy_bunny, "BunnyClient", return_value=client
            ), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return deploy_bunny.main(["--name", "x", "--mode", mode, "--bundle", bundle.name, *extra])

    def web_client(self):
        client = FakeClient(
            scripts=[{"Id": 1, "Name": "x", "ScriptType": 2}],
            pull_zone={
                "Id": 7, "Name": "x", "MiddlewareScriptId": 1, "EdgeRules": [],
                "OriginUrl": "https://inherently-ethical-gelding.edgecompute.app",
                "Hostnames": [{"Value": "x.b-cdn.net", "IsSystemHostname": True}],
            },
            variables=[{"Id": 9, "Name": "PUBLIC_HOST_OVERRIDE", "DefaultValue": "divine.video"}],
        )
        return client

    def prepare_web(self, client, *args):
        return self._run(client, "middleware", extra=["--prepare-web", *args])

    def test_prepares_isolated_web_zone_and_clears_preview_override(self):
        client = self.web_client()
        self.assertEqual(self.prepare_web(client), 0)
        values = {v["Name"]: v["DefaultValue"] for v in client.variables}
        self.assertEqual(values["PUBLIC_HOST_OVERRIDE"], "")
        self.assertEqual(values["USERNAME_SOURCE"], "name-server")
        self.assertEqual(values["PULL_ZONE_ORIGIN_URL"], client.pull_zone["OriginUrl"])
        self.assertIs(client.pull_zone["VerifyOriginSSL"], True)
        self.assertIs(client.pull_zone["EnableHostnameVary"], True)
        self.assertTrue(any(path.endswith("/publish") for _, path, _ in client.calls))
        self.assertFalse(any("addHostname" in path for _, path, _ in client.calls))

    def test_web_redeploy_preserves_no_store_for_discovery_and_short_links(self):
        for web in (True, False):
            client = self.web_client()
            if not web:
                client.pull_zone["OriginUrl"] = "https://relay.divine.video"
            deploy_bunny.configure_api_pull_zone(client, 7, middleware_script_id=1)
            rules = [body for _, path, body in client.calls if path.endswith("/edgerules/addOrUpdate")]
            by_pattern = {
                pattern: rule for rule in rules for trigger in rule["Triggers"]
                for pattern in trigger["PatternMatches"]
            }
            routes = ["*://*/.well-known/*", "*://*/ap", "*://*/ap/*", "*://*/nodeinfo",
                      "*://*/nodeinfo/*", "*://*/api/docs*"]
            if web:
                routes.extend(["*://*/ap?*", "*://*/nodeinfo?*"])
            for host in ("divine.video", "www.divine.video"):
                for path in ("/l", "/api/links"):
                    routes.extend(f"*://{host}{path}{tail}" for tail in ("", "?*", "/*"))
            for route in routes:
                rule = by_pattern[route]
                self.assertEqual(rule["ActionParameter1"], "0")
                self.assertEqual(rule.get("ExtraActions", []), [{
                    "ActionType": 5, "ActionParameter1": "Cache-Control", "ActionParameter2": "private, no-store",
                }] if web else [], route)
            self.assertFalse(by_pattern["*://*/api/sounds/*/videos?*"].get("ExtraActions"))

    def test_web_preparation_refuses_other_targets_before_writes(self):
        for change in (
            {"Hostnames": [{"Value": "api.divine.video", "IsSystemHostname": False}]},
            {"Hostnames": []}, {"Name": "other"}, {"MiddlewareScriptId": 2},
            {"OriginUrl": "https://relay.divine.video"},
        ):
            with self.subTest(change=change):
                client = self.web_client()
                client.pull_zone.update(change)
                self.assertEqual(self.prepare_web(client), 2)
                self.assertTrue(all(method == "GET" for method, _, _ in client.calls))
        for field in ("scripts", "linked_pull_zones"):
            client = self.web_client()
            setattr(client, field, [])
            self.assertEqual(self.prepare_web(client), 2)
            self.assertTrue(all(method == "GET" for method, _, _ in client.calls))

    def test_web_preparation_rejects_host_and_setting_overrides(self):
        for args in (("--hostname", "divine.video"), ("--env", "PUBLIC_HOST_OVERRIDE=divine.video"),
                     ("--origin", "https://relay.divine.video"), ("--load-free-cert",)):
            client = self.web_client()
            with self.subTest(args=args), self.assertRaises(SystemExit):
                self.prepare_web(client, *args)
            self.assertEqual(client.calls, [])

    def test_web_preparation_requires_a_new_release_and_enabled_rules(self):
        for ignored in ("/publish", "/edgerules/addOrUpdate"):
            client = self.web_client()
            original = client.request

            def ignore_write(method, path, body=None):
                if method == "POST" and path.endswith(ignored):
                    return {}
                return original(method, path, body)

            with self.subTest(ignored=ignored), mock.patch.object(client, "request", side_effect=ignore_write):
                self.assertEqual(self.prepare_web(client), 2)
                if ignored != "/publish":
                    self.assertFalse(any(path.endswith("/publish") for _, path, _ in client.calls))

    def test_web_preparation_checks_settings_before_publish(self):
        for field in ("VerifyOriginSSL", "EnableHostnameVary", "EdgeScriptExecutionPhase", "QueryStringVaryParameters"):
            with self.subTest(field=field):
                client = self.web_client()
                client.ignored_pull_zone_fields = (field,)
                self.assertEqual(self.prepare_web(client), 2)
                self.assertFalse(any(path.endswith("/publish") for _, path, _ in client.calls))
        client = self.web_client()
        with mock.patch.object(deploy_bunny, "upsert_env_vars"):
            self.assertEqual(self.prepare_web(client), 2)
        self.assertFalse(any(path.endswith("/publish") for _, path, _ in client.calls))

    def test_pull_zone_cache_key_varies_on_public_hostname(self):
        client = FakeClient()
        deploy_bunny.configure_api_pull_zone(client, 7, middleware_script_id=1)
        settings = next(body for method, path, body in client.calls if method == "POST" and path == "/pullzone/7")
        # Origin requests share one rewritten Host, so the public hostname must stay in the key.
        self.assertIs(settings["EnableHostnameVary"], True)

    def test_refuses_to_overwrite_script_of_other_type(self):
        client = FakeClient(scripts=[{"Id": 1, "Name": "x", "ScriptType": 1}])
        self.assertEqual(self._run(client, "middleware"), 2)
        self.assertFalse(any(path.endswith("/code") for _, path, _ in client.calls))

    def test_refuses_stale_middleware_bundle_before_api_calls(self):
        client = FakeClient(scripts=[{"Id": 1, "Name": "x", "ScriptType": 2}])
        stale_bundle = "BunnySDK.net.http.servePullZone().onOriginRequest(ctx => ctx.request)"
        self.assertEqual(self._run(client, "middleware", code=stale_bundle), 2)
        self.assertEqual(client.calls, [])

    def test_standalone_deploys_without_a_pull_zone(self):
        client = FakeClient(scripts=[{"Id": 1, "Name": "x", "ScriptType": 1}], linked_pull_zones=[])
        self.assertEqual(self._run(client, "standalone"), 0)
        self.assertTrue(any(path.endswith("/publish") for _, path, _ in client.calls))
        self.assertFalse(any(path.startswith("/pullzone") for _, path, _ in client.calls))

    def test_refuses_to_publish_standalone_on_a_cached_pull_zone(self):
        client = FakeClient(scripts=[{"Id": 1, "Name": "x", "ScriptType": 1}])
        self.assertEqual(self._run(client, "standalone"), 2)
        self.assertTrue(all(method == "GET" for method, _, _ in client.calls))

    def test_refuses_to_publish_middleware_linked_to_multiple_pull_zones(self):
        client = FakeClient(
            scripts=[{"Id": 1, "Name": "x", "ScriptType": 2}],
            linked_pull_zones=[{"Id": 7}, {"Id": 8}],
        )
        self.assertEqual(self._run(client, "middleware"), 2)
        self.assertTrue(all(method == "GET" for method, _, _ in client.calls))

    def test_reuses_script_of_matching_type_and_reconciles_rules(self):
        client = FakeClient(scripts=[{"Id": 1, "Name": "x", "ScriptType": 2}])
        self.assertEqual(self._run(client, "middleware"), 0)
        settings = next(body for method, path, body in client.calls if method == "POST" and path == "/pullzone/7")
        self.assertEqual(settings["EdgeScriptExecutionPhase"], 2)
        self.assertEqual(settings["MiddlewareScriptId"], 1)
        self.assertIs(settings["EnableWebSockets"], True)
        self.assertNotIn("EnableWebSocket", settings)
        rules = [body for method, path, body in client.calls if path.endswith("/edgerules/addOrUpdate")]
        descriptions = [r["Description"] for r in rules]
        self.assertEqual(len(descriptions), len(set(descriptions)))
        self.assertLessEqual(
            len(rules),
            20,
            "Repository test cap keeps managed rules <= 20 (Bunny's documented default limit is 50)",
        )
        for rule in rules:
            self.assertLessEqual(
                len(rule["Triggers"]),
                5,
                f"Bunny API allows max 5 Triggers per Edge Rule: {rule['Description']}",
            )
            for trigger in rule["Triggers"]:
                self.assertLessEqual(
                    len(trigger.get("PatternMatches", [])),
                    5,
                    f"Bunny API allows max 5 PatternMatches per trigger: {rule['Description']}",
                )
        patterns = [p for r in rules for t in r["Triggers"] for p in t.get("PatternMatches", [])]
        for route in (
            "*://*/v1/account/moderation-status?*",
            "*://www.divine.video/api/links?*",
            "*://divine.video/l?*",
            "*://*/api/users/*/recommendations?*followed_hashtags*",
            "*://*/api/users/*/recommendations/?*followed_hashtags*",
            "*://*/api/users/*/recommendations?*preferred_languages*",
            "*://*/api/users/*/recommendations/?*preferred_languages*",
            "*://*/api/users/*/recommendations?*seed*",
            "*://*/api/users/*/recommendations/?*seed*",
        ):
            self.assertIn(route, patterns)
        self.assertNotIn("divine-router: bypass cache for user nutzap info (kind 10019)", descriptions)
        header_actions = []
        for r in rules:
            actions = [(r["ActionType"], r.get("ActionParameter1"))] + [
                (ea["ActionType"], ea.get("ActionParameter1")) for ea in r.get("ExtraActions", [])
            ]
            for t in r["Triggers"]:
                if t.get("Type") == 1:
                    for action_type, param in actions:
                        header_actions.append((action_type, param, t.get("Parameter1")))
        self.assertIn((3, "0", "Authorization"), header_actions)
        self.assertIn((5, "Cache-Control", "Authorization"), header_actions)
        self.assertIn((3, "0", "X-Pubkey"), header_actions)
        self.assertIn((5, "Cache-Control", "X-Pubkey"), header_actions)
        self.assertIn((3, "0", "User-Agent"), header_actions)
        self.assertIn((5, "Cache-Control", "User-Agent"), header_actions)
        self.assertIn((34, None, "User-Agent"), header_actions)

    def assert_router_patterns(self, names, patterns):
        source = (_BUNNY_DIR / "src" / "router.ts").read_text(encoding="utf-8")
        tokens = set()
        for name in names:
            match = re.search(rf"const {name}: readonly string\[\] = \[(.*?)\];", source, re.S)
            self.assertIsNotNone(match)
            tokens.update(re.findall(r'"([^"]+)"', match.group(1)))
        self.assertCountEqual(patterns, [deploy_bunny.user_agent_pattern(t) for t in tokens])

    def test_user_agent_rules_cover_router_policy(self):
        client = FakeClient(scripts=[{"Id": 1, "Name": "x", "ScriptType": 2}])
        self.assertEqual(self._run(client, "middleware"), 0)
        rules = [body for _, path, body in client.calls if path.endswith("/edgerules/addOrUpdate")]
        ua_rules = [
            (rule, trigger["PatternMatches"]) for rule in rules
            for trigger in rule["Triggers"]
            if trigger.get("Parameter1") == "User-Agent"
        ]
        self.assert_router_patterns(
            ("BLOCKED_SCRAPER_USER_AGENTS", "BLOCKED_SCRAPER_SUBSTRINGS", "ASSISTANT_GUIDE_ONLY_USER_AGENTS"),
            [p for rule, patterns in ua_rules if rule["ActionType"] == 3 for p in patterns],
        )
        self.assert_router_patterns(
            ("SEARCH_CRAWLER_PATTERNS", "SOCIAL_CRAWLER_PATTERNS"),
            [p for rule, patterns in ua_rules if rule["ActionType"] == 34 for p in patterns],
        )
        self.assertEqual(
            deploy_bunny.user_agent_pattern("sample-bot/2."),
            "pattern:[sS][aA][mM][pP][lL][eE]%-[bB][oO][tT]/2%.",
        )

    def test_retires_legacy_nutzap_rule_only_after_pre_cache_readback(self):
        legacy_rule = {
            "Description": "divine-router: bypass cache for user nutzap info (kind 10019)",
            "Guid": "legacy-nutzap-rule",
        }
        for ignored in ((), ("EdgeScriptExecutionPhase",), ("MiddlewareScriptId",)):
            with self.subTest(ignored_pull_zone_fields=ignored):
                client = FakeClient(
                    scripts=[{"Id": 1, "Name": "x", "ScriptType": 2}],
                    pull_zone={"Id": 7, "Hostnames": [], "EdgeRules": [legacy_rule]},
                    ignored_pull_zone_fields=ignored,
                )
                self.assertEqual(self._run(client, "middleware"), 2 if ignored else 0)
                removed = ("DELETE", "/pullzone/7/edgerules/legacy-nutzap-rule", None)
                if ignored:
                    self.assertNotIn(removed, client.calls)
                    self.assertFalse(any(path.endswith("/edgerules/addOrUpdate") for _, path, _ in client.calls))
                else:
                    updated_at = next(
                        i for i, (method, path, _) in enumerate(client.calls)
                        if method == "POST" and path == "/pullzone/7"
                    )
                    read_back_at = client.calls.index(("GET", "/pullzone/7", None), updated_at + 1)
                    self.assertLess(read_back_at, client.calls.index(removed))


if __name__ == "__main__":
    unittest.main()
