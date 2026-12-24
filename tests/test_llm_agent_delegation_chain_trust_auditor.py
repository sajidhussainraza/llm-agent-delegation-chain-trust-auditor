import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from llm_agent_delegation_chain_trust_auditor import (  # noqa: E402
    audit, load_declaration, load_policy, main, render_csv, render_text,
)

ROOT = os.path.join(os.path.dirname(__file__), "..")


def clean():
    return {
        "system": "test",
        "audit_logging": True,
        "agents": [
            {"id": "orchestrator", "trust": "trusted", "can_delegate": True,
             "tools": ["web_search", "send_email"], "scopes": ["tickets:read", "tickets:reply"],
             "approval_required_for": ["send_email"]},
            {"id": "researcher", "trust": "trusted", "can_delegate": False,
             "tools": ["web_search"], "scopes": ["tickets:read"]},
        ],
        "delegations": [
            {"from": "orchestrator", "to": "researcher", "tools": ["web_search"],
             "scopes": ["tickets:read"], "data_classes": ["public"],
             "approval_gate": True, "expires_minutes": 60,
             "credential_mode": "scoped_token"},
        ],
    }


def rules(report):
    return [f.rule for f in report.findings]


class CleanAndScoring(unittest.TestCase):
    def test_clean_scores_100(self):
        r = audit(clean())
        self.assertEqual((r.score, r.grade, r.verdict, r.findings), (100, "A", "CLEAN", []))

    def test_critical_verdict_and_floor(self):
        d = clean()
        d["delegations"][0]["credential_mode"] = "passthrough"
        r = audit(d)
        self.assertEqual(r.verdict, "CRITICAL")
        self.assertEqual(r.score, 75)

    def test_score_never_below_zero(self):
        r = audit(load_declaration(os.path.join(ROOT, "examples/sample-critical.json")))
        self.assertEqual(r.score, 0)
        self.assertEqual(r.grade, "F")

    def test_exposed_sample(self):
        r = audit(load_declaration(os.path.join(ROOT, "examples/sample-exposed.json")))
        self.assertEqual(r.verdict, "EXPOSED")
        self.assertIn("confused-deputy", rules(r))

    def test_counts(self):
        r = audit(load_declaration(os.path.join(ROOT, "examples/sample-critical.json")))
        self.assertEqual(sum(r.counts().values()), len(r.findings))
        self.assertGreater(r.counts()["critical"], 0)


class Widening(unittest.TestCase):
    def test_scope_widening(self):
        d = clean()
        d["delegations"][0]["scopes"] = ["admin"]
        self.assertIn("scope-widening", rules(audit(d)))

    def test_tool_widening(self):
        d = clean()
        d["delegations"][0]["tools"] = ["shell"]
        self.assertIn("tool-widening", rules(audit(d)))

    def test_write_scope_covers_read(self):
        d = clean()
        d["agents"][0]["scopes"] = ["tickets:write"]
        self.assertNotIn("scope-widening", rules(audit(d)))

    def test_read_scope_does_not_cover_write(self):
        d = clean()
        d["agents"][0]["scopes"] = ["tickets:read"]
        d["delegations"][0]["scopes"] = ["tickets:write"]
        self.assertIn("scope-widening", rules(audit(d)))

    def test_admin_covers_any_scope_but_is_flagged_sensitive(self):
        d = clean()
        d["agents"][0]["scopes"] = ["admin"]
        d["delegations"][0]["scopes"] = ["billing:read"]
        d["delegations"][0]["approval_gate"] = False
        r = rules(audit(d))
        self.assertNotIn("scope-widening", r)

    def test_confused_deputy(self):
        d = clean()
        d["agents"][1]["tools"] = ["web_search", "shell"]
        d["agents"][1]["approval_required_for"] = ["shell"]
        self.assertIn("confused-deputy", rules(audit(d)))

    def test_no_confused_deputy_when_grant_covers_tools(self):
        d = clean()
        d["agents"][0]["tools"] += ["shell"]
        d["agents"][0]["approval_required_for"] += ["shell"]
        d["agents"][1]["tools"] = ["web_search", "shell"]
        d["agents"][1]["approval_required_for"] = ["shell"]
        d["delegations"][0]["tools"] = ["web_search", "shell"]
        self.assertNotIn("confused-deputy", rules(audit(d)))


class TrustBoundaries(unittest.TestCase):
    def test_untrusted_sensitive_tool(self):
        d = clean()
        d["agents"][1]["trust"] = "external"
        d["agents"][1]["tools"] = ["web_search", "http_post"]
        d["agents"][1]["approval_required_for"] = ["http_post"]
        self.assertIn("untrusted-sensitive-tool", rules(audit(d)))

    def test_untrusted_sensitive_data(self):
        d = clean()
        d["agents"][1]["trust"] = "third_party"
        d["delegations"][0]["data_classes"] = ["pii"]
        self.assertIn("untrusted-sensitive-data", rules(audit(d)))

    def test_trusted_sensitive_data_ok(self):
        d = clean()
        d["delegations"][0]["data_classes"] = ["pii"]
        self.assertNotIn("untrusted-sensitive-data", rules(audit(d)))

    def test_transitive_untrusted_reach(self):
        d = {
            "system": "t", "audit_logging": True,
            "agents": [
                {"id": "ext", "trust": "external", "can_delegate": True,
                 "tools": ["web_search"], "scopes": ["r:read"]},
                {"id": "mid", "trust": "trusted", "can_delegate": True,
                 "tools": ["web_search"], "scopes": ["r:read"]},
                {"id": "vault", "trust": "trusted", "can_delegate": False,
                 "tools": ["shell"], "scopes": ["r:read"],
                 "approval_required_for": ["shell"]},
            ],
            "delegations": [
                {"from": "ext", "to": "mid", "tools": ["web_search"], "scopes": ["r:read"],
                 "approval_gate": True, "expires_minutes": 10, "credential_mode": "scoped_token"},
                {"from": "mid", "to": "vault", "tools": ["web_search"], "scopes": ["r:read"],
                 "approval_gate": True, "expires_minutes": 10, "credential_mode": "scoped_token"},
            ],
        }
        self.assertIn("transitive-untrusted-reach", rules(audit(d)))

    def test_unknown_trust_treated_as_untrusted(self):
        d = clean()
        del d["agents"][1]["trust"]
        d["delegations"][0]["data_classes"] = ["secrets"]
        self.assertIn("untrusted-sensitive-data", rules(audit(d)))


class GraphShape(unittest.TestCase):
    def test_cycle(self):
        d = clean()
        d["agents"][1]["can_delegate"] = True
        d["delegations"].append(
            {"from": "researcher", "to": "orchestrator", "tools": ["web_search"],
             "scopes": ["tickets:read"], "approval_gate": True,
             "expires_minutes": 10, "credential_mode": "scoped_token"})
        self.assertIn("delegation-cycle", rules(audit(d)))

    def test_self_delegation(self):
        d = clean()
        d["delegations"][0]["to"] = "orchestrator"
        r = rules(audit(d))
        self.assertIn("self-delegation", r)
        self.assertNotIn("delegation-cycle", r)

    def test_depth_exceeded(self):
        agents = [{"id": f"a{i}", "trust": "trusted", "can_delegate": True,
                   "tools": ["web_search"], "scopes": ["r:read"]} for i in range(6)]
        delegations = [{"from": f"a{i}", "to": f"a{i+1}", "tools": ["web_search"],
                        "scopes": ["r:read"], "approval_gate": True,
                        "expires_minutes": 10, "credential_mode": "scoped_token"}
                       for i in range(5)]
        d = {"system": "t", "audit_logging": True, "agents": agents, "delegations": delegations}
        self.assertIn("depth-exceeded", rules(audit(d)))
        policy = load_policy(None)
        policy["max_delegation_depth"] = 5
        self.assertNotIn("depth-exceeded", rules(audit(d, policy)))

    def test_unknown_agent(self):
        d = clean()
        d["delegations"][0]["to"] = "ghost"
        self.assertIn("unknown-agent", rules(audit(d)))

    def test_duplicate_agent_id(self):
        d = clean()
        d["agents"].append(dict(d["agents"][1]))
        self.assertIn("duplicate-agent-id", rules(audit(d)))

    def test_orphan_agent(self):
        d = clean()
        d["agents"].append({"id": "idle", "trust": "trusted", "tools": [], "scopes": []})
        self.assertIn("orphan-agent", rules(audit(d)))

    def test_delegation_not_permitted(self):
        d = clean()
        d["agents"][0]["can_delegate"] = False
        self.assertIn("delegation-not-permitted", rules(audit(d)))


class GrantHygiene(unittest.TestCase):
    def test_credential_passthrough_variants(self):
        for mode in ("passthrough", "shared_secret", "shared", "forwarded"):
            d = clean()
            d["delegations"][0]["credential_mode"] = mode
            self.assertIn("credential-passthrough", rules(audit(d)), mode)

    def test_scoped_token_ok(self):
        self.assertNotIn("credential-passthrough", rules(audit(clean())))

    def test_missing_expiry(self):
        d = clean()
        del d["delegations"][0]["expires_minutes"]
        self.assertIn("missing-expiry", rules(audit(d)))

    def test_excessive_expiry_and_policy_override(self):
        d = clean()
        d["delegations"][0]["expires_minutes"] = 10080
        self.assertIn("excessive-expiry", rules(audit(d)))
        policy = load_policy(None)
        policy["max_grant_minutes"] = 20000
        self.assertNotIn("excessive-expiry", rules(audit(d, policy)))

    def test_sensitive_without_approval(self):
        d = clean()
        d["delegations"][0]["tools"] = ["send_email"]
        d["delegations"][0]["approval_gate"] = False
        self.assertIn("sensitive-without-approval", rules(audit(d)))

    def test_sensitive_scope_suffix_counts(self):
        d = clean()
        d["agents"][0]["scopes"] += ["ops:write"]
        d["delegations"][0]["scopes"] = ["ops:write"]
        d["delegations"][0]["approval_gate"] = False
        self.assertIn("sensitive-without-approval", rules(audit(d)))

    def test_wildcard_privilege(self):
        d = clean()
        d["agents"][0]["scopes"] = ["*"]
        self.assertIn("wildcard-privilege", rules(audit(d)))

    def test_sensitive_tool_no_approval_policy(self):
        d = clean()
        d["agents"][0]["approval_required_for"] = []
        self.assertIn("sensitive-tool-no-approval-policy", rules(audit(d)))

    def test_audit_logging_missing(self):
        d = clean()
        d["audit_logging"] = False
        self.assertIn("audit-logging-missing", rules(audit(d)))


class RenderingAndCli(unittest.TestCase):
    def test_text_and_csv_render(self):
        r = audit(load_declaration(os.path.join(ROOT, "examples/sample-critical.json")))
        self.assertIn("CRITICAL", render_text(r))
        self.assertIn("credential-passthrough", render_csv(r))

    def test_json_dict_shape(self):
        d = audit(clean()).to_dict()
        self.assertEqual(d["verdict"], "CLEAN")
        json.dumps(d)  # serialisable

    def test_policy_file_overrides(self):
        policy = load_policy(os.path.join(ROOT, "examples/policy.json"))
        self.assertEqual(policy["max_delegation_depth"], 2)
        self.assertIn("shell", policy["sensitive_tools"])  # defaults retained

    def test_main_exit_codes(self):
        clean_path = os.path.join(ROOT, "examples/sample-clean.json")
        crit_path = os.path.join(ROOT, "examples/sample-critical.json")
        self.assertEqual(main([clean_path, "--fail-on", "low"]), 0)
        self.assertEqual(main([crit_path, "--fail-on", "high"]), 2)
        self.assertEqual(main([crit_path]), 0)
        self.assertEqual(main(["/nonexistent/declaration.json"]), 1)

    def test_main_rejects_bad_declaration(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"nope": []}, fh)
            path = fh.name
        try:
            self.assertEqual(main([path]), 1)
        finally:
            os.unlink(path)

    def test_cli_subprocess_json(self):
        out = subprocess.run(
            [sys.executable, os.path.join(ROOT, "llm_agent_delegation_chain_trust_auditor.py"),
             os.path.join(ROOT, "examples/sample-clean.json"), "--format", "json"],
            capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(out.stdout)["score"], 100)

    def test_audit_does_not_mutate_input(self):
        d = clean()
        snapshot = copy.deepcopy(d)
        audit(d)
        self.assertEqual(d, snapshot)


if __name__ == "__main__":
    unittest.main()
