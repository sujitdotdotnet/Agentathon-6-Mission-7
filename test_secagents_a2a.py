"""Unit and API integration tests for pure A2A v1.0 SecAgents integration."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

import app as app_module
import secagents_a2a as a2a
from scripts import post_approval_notify as notify
from scripts import run_secagents_a2a as runner

SAMPLE_AGENT_CARD = {
    "name": "SecAgents",
    "version": "1.0.5",
    "description": "Security assessment by six cooperating agents.",
    "supportedInterfaces": [
        {
            "url": "https://secagents-mcp.onrender.com/a2a",
            "protocolBinding": "JSONRPC",
            "protocolVersion": "1.0",
        }
    ],
    "capabilities": {"streaming": False, "pushNotifications": False},
    "skills": [{"id": "security-assessment", "name": "Security assessment"}],
}

SAMPLE_STRUCTURED = {
    "overall_risk": "HIGH",
    "owasp_score": 68.5,
    "findings": [
        {
            "id": "CVE-2024-12345",
            "severity": "CRITICAL",
            "domain": "dependencies",
            "title": "Critical dependency bug with <script> & \"quotes\"",
            "description": "Affected package allows remote code execution <test> & bypass.",
            "remediation": "Upgrade package to >=2.0.0 & verify lockfile.",
            "cis_reference": "CWE-94",
            "in_kev": True,
        },
        {
            "id": "IAM-001",
            "severity": "HIGH",
            "domain": "iam",
            "title": "Wildcard IAM Action",
            "description": "Policy grants * actions.",
            "remediation": "Apply least privilege.",
        },
        {
            "id": "NET-002",
            "severity": "MEDIUM",
            "domain": "network",
            "title": "Broad egress rule",
            "description": "Egress open to 0.0.0.0/0.",
        },
    ],
    "compliance": {
        "failed_checks": [{"title": "CIS 1.16: Avoid full '*' IAM privileges"}],
    },
    "containment": {
        "actions": [{"action": "Rotate exposed IAM credentials immediately"}],
    },
    "correlation": {"summary": "Exposed IAM policy amplifies CVE-2024-12345 risk."},
    "critic_review": {"confidence": 0.88, "notes": "Verified against dependency manifest."},
}

SAMPLE_MARKDOWN = """# Security Assessment

Overall Risk: **HIGH**
Critical: 1 | High: 1 | Medium: 1 | Low: 0

- CVE-2024-12345 detected in requirements.txt (CISA KEV)
- Wildcard IAM policy `<Admin>` & unrestricted rule
"""


def _mock_task_response(state: str = "TASK_STATE_COMPLETED", task_id: str = "task-123") -> dict:
    return {
        "jsonrpc": "2.0",
        "id": "rpc-1",
        "result": {
            "task": {
                "id": task_id,
                "contextId": "ctx-456",
                "status": {"state": state},
                "artifacts": (
                    [
                        {
                            "artifactId": "art-1",
                            "parts": [
                                {"text": SAMPLE_MARKDOWN, "mediaType": "text/markdown"},
                                {"data": SAMPLE_STRUCTURED, "mediaType": "application/json"},
                            ],
                        }
                    ]
                    if state == "TASK_STATE_COMPLETED"
                    else []
                ),
            }
        },
    }


class TestSecAgentsA2AClient:
    def test_build_headers_default_and_custom(self, monkeypatch):
        monkeypatch.delenv("SECAGENTS_AUTH_HEADER", raising=False)
        monkeypatch.delenv("SECAGENTS_AUTH_PREFIX", raising=False)
        assert a2a.build_headers(api_key="tok-123") == {"Authorization": "Bearer tok-123"}
        assert a2a.build_headers(api_key="") == {}

        monkeypatch.setenv("SECAGENTS_AUTH_HEADER", "X-API-Key")
        assert a2a.build_headers(api_key="tok-456") == {"X-API-Key": "tok-456"}

        monkeypatch.setenv("SECAGENTS_AUTH_HEADER", "Authorization")
        monkeypatch.setenv("SECAGENTS_AUTH_PREFIX", "none")
        assert a2a.build_headers(api_key="tok-raw") == {"Authorization": "tok-raw"}

    def test_resolve_base_url_strips_known_suffixes(self):
        assert a2a.resolve_base_url("https://example.com/a2a/") == "https://example.com"
        assert (
            a2a.resolve_base_url("https://example.com/.well-known/agent-card.json")
            == "https://example.com"
        )

    def test_build_assessment_prompt_modes(self):
        assert a2a.build_assessment_prompt(demo_mode=True) == "Run the demo scenario."

        public_prompt = a2a.build_assessment_prompt(
            repo_url="https://github.com/org/repo",
            requirements="fastapi==0.115.0",
            is_private=False,
        )
        assert "https://github.com/org/repo" in public_prompt
        assert "fastapi==0.115.0" in public_prompt

        # Private repo uses ### FILE: bundle and must not pass GitHub URL as primary target
        private_prompt = a2a.build_assessment_prompt(
            code="### FILE: main.tf\nresource \"aws_s3_bucket\" \"b\" {}",
            repo_url="https://github.com/org/private",
            is_private=True,
        )
        assert "### FILE: main.tf" in private_prompt
        assert "https://github.com/org/private" not in private_prompt

        raw_iac = a2a.build_assessment_prompt(code="resource \"null_resource\" \"x\" {}", filename="site.tf")
        assert "### FILE: site.tf" in raw_iac

    def test_discover_agent_card(self):
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/.well-known/agent-card.json"
            assert "authorization" not in {k.lower() for k in request.headers.keys()}
            return httpx.Response(200, json=SAMPLE_AGENT_CARD)

        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            info = a2a.discover_agent_card(base_url="https://secagents-mcp.onrender.com", client=client)

        assert info["endpoint_url"] == "https://secagents-mcp.onrender.com/a2a"
        assert info["protocol_version"] == "1.0"
        assert info["version"] == "1.0.5"
        assert info["name"] == "SecAgents"

    def test_send_a2a_assessment_immediate_completion(self):
        calls: list[dict] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "GET":
                return httpx.Response(200, json=SAMPLE_AGENT_CARD)
            assert request.headers["Authorization"] == "Bearer secret-key"
            body = json.loads(request.content.decode("utf-8"))
            calls.append(body)
            assert body["method"] == "SendMessage"
            assert body["params"]["message"]["role"] == "ROLE_USER"
            return httpx.Response(200, json=_mock_task_response("TASK_STATE_COMPLETED", "task-001"))

        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            res = a2a.send_a2a_assessment(
                repo_url="https://github.com/org/demo",
                api_key="secret-key",
                base_url="https://secagents-mcp.onrender.com",
                client=client,
                max_attempts=1,
            )

        assert len(calls) == 1
        assert res["protocol"] == "a2a-1.0"
        assert res["task_id"] == "task-001"
        assert res["summary"]["overall_risk"] == "HIGH"
        assert res["summary"]["critical_count"] == 1
        assert res["summary"]["high_count"] == 1
        assert res["summary"]["medium_count"] == 1
        assert res["summary"]["has_blocking_findings"] is True
        assert "CVE-2024-12345" in res["summary"]["cves"]
        assert "CVE-2024-12345" in res["summary"]["kev_hits"]
        assert res["summary"]["owasp_score"] == 68.5

        audit_dicts = a2a.a2a_findings_to_audit_dicts(res["summary"], res["structured_data"])
        assert len(audit_dicts) == 3
        assert audit_dicts[0]["severity"] == "critical"
        assert "CVE-2024-12345" in audit_dicts[0]["title"]

    def test_send_a2a_assessment_polls_get_task(self):
        methods: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "GET":
                return httpx.Response(200, json=SAMPLE_AGENT_CARD)
            body = json.loads(request.content.decode("utf-8"))
            methods.append(body["method"])
            if body["method"] == "SendMessage":
                return httpx.Response(200, json=_mock_task_response("TASK_STATE_WORKING", "task-poll"))
            assert body["params"] == {"id": "task-poll"}
            return httpx.Response(200, json=_mock_task_response("TASK_STATE_COMPLETED", "task-poll"))

        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            res = a2a.send_a2a_assessment(
                demo_mode=True,
                api_key="secret-key",
                client=client,
                poll_interval=0.0,
                max_attempts=1,
            )

        assert methods == ["SendMessage", "GetTask"]
        assert res["state"] == "TASK_STATE_COMPLETED"

    def test_send_a2a_assessment_handles_errors_without_retrying_auth(self):
        post_count = 0

        def auth_fail_handler(request: httpx.Request) -> httpx.Response:
            nonlocal post_count
            if request.method == "GET":
                return httpx.Response(200, json=SAMPLE_AGENT_CARD)
            post_count += 1
            return httpx.Response(401, json={"error": "unauthorized"})

        with httpx.Client(transport=httpx.MockTransport(auth_fail_handler)) as client:
            with pytest.raises(a2a.SecAgentsA2AError) as exc_info:
                a2a.send_a2a_assessment(
                    demo_mode=True,
                    api_key="bad-key",
                    client=client,
                    max_attempts=3,
                    retry_base_delay=0.0,
                )
        assert exc_info.value.status_code == 401
        assert post_count == 1

        def rpc_error_handler(request: httpx.Request) -> httpx.Response:
            if request.method == "GET":
                return httpx.Response(200, json=SAMPLE_AGENT_CARD)
            return httpx.Response(
                200,
                json={"jsonrpc": "2.0", "id": "1", "error": {"code": -32600, "message": "Bad input"}},
            )

        with httpx.Client(transport=httpx.MockTransport(rpc_error_handler)) as client:
            with pytest.raises(a2a.SecAgentsA2AError) as rpc_exc:
                a2a.send_a2a_assessment(demo_mode=True, api_key="ok-key", client=client, max_attempts=3)
        assert rpc_exc.value.code == -32600


class TestRunnerAndReports:
    def test_workspace_collectors(self, tmp_path: Path):
        (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "x" {}', encoding="utf-8")
        (tmp_path / "requirements.txt").write_text("httpx>=0.27.0\n", encoding="utf-8")
        (tmp_path / ".env").write_text("SECRET=should-not-leak\n", encoding="utf-8")
        wf_dir = tmp_path / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "ci.yml").write_text("name: CI\n", encoding="utf-8")

        bundle = runner.collect_workspace_code_bundle(tmp_path)
        assert "### FILE: main.tf" in bundle
        assert "should-not-leak" not in bundle
        assert "### FILE: .github/workflows/ci.yml" in bundle

        reqs = runner.extract_requirements_text(tmp_path)
        assert "httpx>=0.27.0" in reqs

        cfg = runner.collect_config_yaml(tmp_path)
        assert "ci.yml" in cfg

    def test_generate_all_six_reports_and_github_outputs(self, tmp_path: Path):
        summary = a2a.evaluate_a2a_response(SAMPLE_MARKDOWN, SAMPLE_STRUCTURED, [SAMPLE_MARKDOWN])
        result = {
            "protocol": "a2a-1.0",
            "agent": {"name": "SecAgents", "version": "1.0.5"},
            "endpoint_url": "https://secagents-mcp.onrender.com/a2a",
            "task_id": "task-999",
            "context_id": "ctx-999",
            "state": "TASK_STATE_COMPLETED",
            "markdown": SAMPLE_MARKDOWN,
            "structured_data": SAMPLE_STRUCTURED,
            "summary": summary,
        }

        out_dir = tmp_path / "reports"
        final_summary = runner.generate_all_reports(result, repo_url="https://github.com/org/repo", reports_dir=out_dir)

        for ext in ("md", "json", "pptx", "docx", "xlsx", "pdf"):
            path = out_dir / f"secagents-report.{ext}"
            assert path.is_file(), f"Missing {path}"
            assert path.stat().st_size > 100, f"Empty {path}"

        assert (out_dir / "secagents-summary.json").is_file()
        assert set(["md", "json", "pptx", "docx", "xlsx", "pdf"]).issubset(set(final_summary["generated_files"]))

        # Validate binary files open cleanly
        from docx import Document
        from openpyxl import load_workbook
        from pptx import Presentation

        assert len(Presentation(str(out_dir / "secagents-report.pptx")).slides) == 5
        doc = Document(str(out_dir / "secagents-report.docx"))
        assert len(doc.paragraphs) > 0
        wb = load_workbook(str(out_dir / "secagents-report.xlsx"))
        assert wb.sheetnames == ["Summary", "Findings", "Compliance & Containment", "CVEs"]
        pdf_bytes = (out_dir / "secagents-report.pdf").read_bytes()
        assert pdf_bytes.startswith(b"%PDF-")

        gh_out = tmp_path / "github_output.txt"
        runner.write_github_outputs(final_summary, task_id="task-999", agent_version="1.0.5", output_path=str(gh_out))
        out_text = gh_out.read_text(encoding="utf-8")
        assert "overall_risk=HIGH" in out_text
        assert "has_blocking_findings=true" in out_text
        assert "a2a_task_id=task-999" in out_text


class TestPostApprovalNotify:
    def test_jira_and_slack_payloads_and_skip(self, monkeypatch):
        summary = {
            "overall_risk": "HIGH",
            "critical_count": 1,
            "high_count": 2,
            "medium_count": 0,
            "low_count": 0,
            "protocol": "a2a-1.0",
            "owasp_score": 68.5,
            "kev_hits": ["CVE-2024-12345"],
            "generated_files": ["md", "json", "pptx", "docx", "xlsx", "pdf"],
            "top_findings": [{"severity": "CRITICAL", "id": "CVE-2024-12345", "title": "RCE"}],
            "compliance_gaps": ["CIS 1.16"],
            "containment_actions": ["Rotate key"],
        }

        jira = notify.build_jira_payload(
            summary,
            project_key="SEC",
            issue_type="Bug",
            repo="owner/repo",
            sha="abcdef123456",
            approved_by="reviewer",
            run_url="https://github.com/owner/repo/actions/runs/1",
        )
        assert jira["fields"]["project"]["key"] == "SEC"
        assert "secagents-a2a" in jira["fields"]["labels"]
        assert jira["fields"]["priority"]["name"] == "High"

        slack = notify.build_slack_payload(
            summary,
            repo="owner/repo",
            sha="abcdef123456",
            approved_by="reviewer",
            run_url="https://github.com/owner/repo/actions/runs/1",
            jira_info={"key": "SEC-42", "url": "https://jira.example.com/browse/SEC-42"},
        )
        assert "SecAgents A2A" in slack["text"]
        assert any("SEC-42" in json.dumps(b) for b in slack["blocks"])

        for key in ("JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT_KEY", "SLACK_WEBHOOK_URL"):
            monkeypatch.delenv(key, raising=False)
        assert notify.create_jira_ticket(summary, "owner/repo", "abc", "reviewer", "") is None
        assert notify.send_slack_notification(summary, "owner/repo", "abc", "reviewer", "", None) is False


class TestFastAPIA2AEndpoints:
    def test_health_includes_secagents_a2a_configured(self, monkeypatch):
        monkeypatch.delenv("SECAGENTS_API_KEY", raising=False)
        client = TestClient(app_module.app)
        res = client.get("/api/health")
        assert res.status_code == 200
        assert res.json()["secagents_a2a_configured"] is False

        monkeypatch.setenv("SECAGENTS_API_KEY", "live-secagents-token")
        res2 = client.get("/api/health")
        assert res2.status_code == 200
        assert res2.json()["secagents_a2a_configured"] is True

    def test_a2a_card_endpoint_success_and_error(self):
        client = TestClient(app_module.app)
        with patch("app.discover_agent_card", return_value={"name": "SecAgents", "protocol_version": "1.0"}):
            res = client.get("/api/a2a/card")
            assert res.status_code == 200
            assert res.json()["name"] == "SecAgents"

        with patch("app.discover_agent_card", side_effect=a2a.SecAgentsA2AError("unreachable")):
            res_err = client.get("/api/a2a/card")
            assert res_err.status_code == 502

    def test_audit_include_secagents_skipped_when_unconfigured(self, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "")
        monkeypatch.delenv("SECAGENTS_API_KEY", raising=False)
        client = TestClient(app_module.app)
        res = client.post(
            "/api/audit",
            json={
                "code": 'resource "aws_s3_bucket" "b" { bucket = "x" }',
                "include_secagents": True,
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["secagents_a2a"]["status"] == "skipped"
        assert "Skipped" in data["report"]

    def test_audit_include_secagents_merges_findings(self, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "")
        monkeypatch.setenv("SECAGENTS_API_KEY", "test-key")
        mock_summary = a2a.evaluate_a2a_response(SAMPLE_MARKDOWN, SAMPLE_STRUCTURED)
        mock_result = {
            "protocol": "a2a-1.0",
            "agent": {"name": "SecAgents", "version": "1.0.5"},
            "task_id": "task-merge",
            "state": "TASK_STATE_COMPLETED",
            "markdown": SAMPLE_MARKDOWN,
            "structured_data": SAMPLE_STRUCTURED,
            "summary": mock_summary,
        }
        client = TestClient(app_module.app)
        with patch("app.send_a2a_assessment", return_value=mock_result):
            res = client.post(
                "/api/audit",
                json={
                    "code": 'resource "aws_s3_bucket" "b" { bucket = "x" }',
                    "include_secagents": True,
                },
            )
        assert res.status_code == 200
        data = res.json()
        assert data["secagents_a2a"]["status"] == "completed"
        assert data["secagents_a2a"]["task_id"] == "task-merge"
        assert any(w["worker_name"] == "SecAgents A2A Agent" for w in data["workers"])
        assert any("CVE-2024-12345" in f["title"] for f in data["findings"])
        assert "SecAgents A2A Deep Assessment" in data["report"]

    def test_audit_a2a_endpoint_validation_and_success(self, monkeypatch):
        client = TestClient(app_module.app)

        # 400 on empty payload
        res_400 = client.post("/api/audit/a2a", json={})
        assert res_400.status_code == 400

        # 503 when SECAGENTS_API_KEY is unset
        monkeypatch.delenv("SECAGENTS_API_KEY", raising=False)
        res_503 = client.post("/api/audit/a2a", json={"demo_mode": True})
        assert res_503.status_code == 503

        # 200 on mocked success
        monkeypatch.setenv("SECAGENTS_API_KEY", "test-key")
        mock_summary = a2a.evaluate_a2a_response(SAMPLE_MARKDOWN, SAMPLE_STRUCTURED)
        mock_result = {
            "protocol": "a2a-1.0",
            "agent": {"name": "SecAgents", "version": "1.0.5"},
            "task_id": "task-standalone",
            "state": "TASK_STATE_COMPLETED",
            "markdown": SAMPLE_MARKDOWN,
            "structured_data": SAMPLE_STRUCTURED,
            "summary": mock_summary,
        }
        with patch("app.send_a2a_assessment", return_value=mock_result):
            res_200 = client.post("/api/audit/a2a", json={"demo_mode": True})
        assert res_200.status_code == 200
        body = res_200.json()
        assert body["protocol"] == "a2a-1.0"
        assert body["task_id"] == "task-standalone"
        assert len(body["findings"]) == 3

        # 502 on upstream error
        with patch("app.send_a2a_assessment", side_effect=a2a.SecAgentsA2AError("boom")):
            res_502 = client.post("/api/audit/a2a", json={"demo_mode": True})
        assert res_502.status_code == 502
