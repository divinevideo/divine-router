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
    def __init__(self, scripts=None, pull_zone=None, variables=None):
        self.scripts = scripts or []
        self.pull_zone = pull_zone or {"Id": 7, "Hostnames": [], "EdgeRules": []}
        self.variables = variables or []
        self.calls = []

    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        if method == "GET" and path == "/compute/script":
            return {"Items": self.scripts}
        if method == "GET" and path.startswith("/compute/script/"):
            return {"Id": 1, "Name": "x", "EdgeScriptVariables": self.variables, "LinkedPullZones": [{"Id": 7}]}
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

    def _run(self, client, mode):
        with tempfile.NamedTemporaryFile("w", suffix=".js") as bundle:
            bundle.write("export default {}")
            bundle.flush()
            with mock.patch.object(deploy_bunny, "load_api_key", return_value="k"), mock.patch.object(
                deploy_bunny, "BunnyClient", return_value=client
            ), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return deploy_bunny.main(["--name", "x", "--mode", mode, "--bundle", bundle.name])

    def test_refuses_to_overwrite_script_of_other_type(self):
        client = FakeClient(scripts=[{"Id": 1, "Name": "x", "ScriptType": 1}])
        self.assertEqual(self._run(client, "middleware"), 2)
        self.assertFalse(any(path.endswith("/code") for _, path, _ in client.calls))

    def test_reuses_script_of_matching_type_and_reconciles_rules(self):
        client = FakeClient(scripts=[{"Id": 1, "Name": "x", "ScriptType": 1}])
        self.assertEqual(self._run(client, "standalone"), 0)
        settings = next(body for method, path, body in client.calls if method == "POST" and path == "/pullzone/7")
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
            "pattern:^https?://[^/?]+/api/users/[^/?]+/events/%+?0*10019$",
            "pattern:^https?://[^/?]+[^?]*/%.%.?[/%?]",
        ):
            self.assertIn(route, patterns)
        nutzap_rule = next(
            r for r in rules if r["Description"] == "divine-router: bypass cache for user nutzap info (kind 10019)"
        )
        self.assertEqual(nutzap_rule["ActionType"], 3)
        self.assertEqual(nutzap_rule["ActionParameter1"], "0")
        self.assertIn({"ActionType": 34}, nutzap_rule.get("ExtraActions", []))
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
        client = FakeClient(scripts=[{"Id": 1, "Name": "x", "ScriptType": 1}])
        self.assertEqual(self._run(client, "standalone"), 0)
        rules = [body for _, path, body in client.calls if path.endswith("/edgerules/addOrUpdate")]
        ua_rules = [
            (rule, trigger["PatternMatches"]) for rule in rules
            for trigger in rule["Triggers"]
            if trigger.get("Parameter1") == "User-Agent"
        ]
        self.assert_router_patterns(
            ("BLOCKED_SCRAPER_USER_AGENTS", "ASSISTANT_GUIDE_ONLY_USER_AGENTS"),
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

    def test_nutzap_info_edge_rule_matches_canonical_and_variant_urls(self):
        client = FakeClient(scripts=[{"Id": 1, "Name": "x", "ScriptType": 1}])
        self.assertEqual(self._run(client, "standalone"), 0)
        rules = [body for _, path, body in client.calls if path.endswith("/edgerules/addOrUpdate")]
        nutzap_rule = next(
            r for r in rules if r["Description"] == "divine-router: bypass cache for user nutzap info (kind 10019)"
        )
        patterns = [p for t in nutzap_rule["Triggers"] for p in t["PatternMatches"]]

        def bunny_url_matches(pattern: str, url: str) -> bool:
            # Evaluate against the full raw request URL (including query string and
            # unnormalized dot-segments, matching Bunny Pull Zone URL trigger order).
            if pattern.startswith("pattern:"):
                lua = re.sub(
                    r"%(.)",
                    lambda m: re.escape(m.group(1)),
                    pattern[len("pattern:"):],
                )
                return re.search(lua, url) is not None
            regex = "^" + re.escape(pattern).replace(r"\*", ".*") + "$"
            return re.match(regex, url) is not None

        pk = "a" * 64
        video_ending_19 = ("b" * 62) + "19"
        for url in (
            f"https://api.divine.video/api/users/{pk}/events/10019",
            f"https://api.divine.video/api/users/{pk}/events/10019?fresh=1",
            f"https://api.divine.video/api/users/{pk}/events/010019",
            f"https://api.divine.video/api/users/{pk}/events/+10019",
            f"https://api.divine.video/api/users/{pk}/events/%2B10019",
            f"https://api.divine.video/api/users/{pk}/events/%31%30%30%31%39",
            f"https://api.divine.video/api/users/{pk}/events/1001%39",
            f"https://api.divine.video/api/users/{pk}/events/1001%39?fresh=1",
            f"https://api.divine.video/api/users/{pk}/events/100%319",
            f"https://api.divine.video/api/users/{pk}/events/%311019",
            f"https://api.divine.video/api/users/{pk}/events/%311019?fresh=1",
            f"https://api.divine.video/api/users/{pk}/events/./10019",
            f"https://api.divine.video/api/users/{pk}/events/%2e/10019",
            f"https://api.divine.video/api/users/{pk}/events/.?fresh=1",
            f"https://api.divine.video/api/users/{pk}/events/..?fresh=1",
            f"https://api.divine.video/api/users/{pk}/events/%2e?fresh=1",
            f"https://api.divine.video/api/users/{pk}/events/%2e.",
            f"https://api.divine.video/api/foo/../users/{pk}/events/10019",
            f"https://api.divine.video/api/foo/%2e%2e/users/{pk}/events/10019",
        ):
            self.assertTrue(any(bunny_url_matches(p, url) for p in patterns), f"should match {url}")

        for url in (
            f"https://api.divine.video/api/users/{pk}/events/10002",
            f"https://api.divine.video/api/users/{pk}/events/%31%30%30%30%32",
            f"https://api.divine.video/api/users/{pk}/events/11019",
            f"https://api.divine.video/api/users/{pk}/events/malformed19",
            f"https://api.divine.video/api//users/{pk}/events/10019",
            f"https://api.divine.video/api/users/{pk}/events/10019/",
            f"https://api.divine.video/api/videos/%2eordinary",
            f"https://api.divine.video/api/videos/{video_ending_19}",
            f"https://api.divine.video/api/videos%2F{video_ending_19}",
            f"https://api.divine.video/api/lists/{pk}/users%2F19",
            f"https://api.divine.video/api/videos/{pk}/zaps",
            f"https://api.divine.video/api/users/{pk}/videos?cursor=foo%2F10019",
            f"https://api.divine.video/api/videos/{pk}?next=/./foo",
        ):
            self.assertFalse(any(bunny_url_matches(p, url) for p in patterns), f"should not match {url}")


if __name__ == "__main__":
    unittest.main()
