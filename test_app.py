"""Comprehensive tests for the IaC Security Audit Pipeline."""
import os
import pytest
from unittest.mock import Mock, patch, MagicMock
from dataclasses import dataclass
from typing import List

# Import functions from app
import sys
sys.path.insert(0, os.getcwd())

from app import (
    AuditFinding,
    WorkerResult,
    IaCIFormat,
    Severity,
    SecurityDomain,
    render_severity_badge,
    IaCRouter,
    SupervisorAgent,
    BuildArtifact,
    get_build_artifacts,
    get_artifact_data,
)


class TestAuditFinding:
    """Tests for the AuditFinding dataclass."""
    
    def test_audit_finding_creation(self):
        """Test creating an audit finding."""
        finding = AuditFinding(
            domain=SecurityDomain.SECRETS,
            severity=Severity.CRITICAL,
            title="Hardcoded API Key",
            description="Found hardcoded API key in code",
            line_number=42,
            code_snippet='api_key = "sk-12345"',
            remediation="Use environment variables",
            cis_reference="CIS 2.1.1"
        )
        
        assert finding.domain == "secrets"
        assert finding.severity == "critical"
        assert finding.title == "Hardcoded API Key"
        assert finding.line_number == 42
        
    def test_audit_finding_to_dict(self):
        """Test converting audit finding to dictionary."""
        finding = AuditFinding(
            domain=SecurityDomain.IAM,
            severity=Severity.HIGH,
            title="Overprivileged Role",
            description="Role has excessive permissions"
        )
        
        result = finding.to_dict()
        
        assert isinstance(result, dict)
        assert result["domain"] == "iam"
        assert result["severity"] == "high"
        assert result["title"] == "Overprivileged Role"
        
    def test_audit_finding_minimal(self):
        """Test creating audit finding with minimal fields."""
        finding = AuditFinding(
            domain=SecurityDomain.MISCONFIG,
            severity=Severity.LOW,
            title="Missing Tag"
        )
        
        assert finding.remediation is None
        assert finding.code_snippet is None


class TestWorkerResult:
    """Tests for the WorkerResult dataclass."""
    
    def test_worker_result_creation(self):
        """Test creating a worker result."""
        finding = AuditFinding(
            domain=SecurityDomain.SECRETS,
            severity=Severity.CRITICAL,
            title="Secret Exposed"
        )
        
        result = WorkerResult(
            worker_name="Secrets Scanner",
            findings=[finding],
            status="completed",
            execution_time=1.5
        )
        
        assert result.worker_name == "Secrets Scanner"
        assert len(result.findings) == 1
        assert result.status == "completed"
        assert result.execution_time == 1.5


class TestRenderSeverityBadge:
    """Tests for the render_severity_badge function."""
    
    def test_critical_severity_badge(self):
        """Test rendering a critical severity badge."""
        result = render_severity_badge("critical")
        
        assert isinstance(result, str)
        assert "CRITICAL" in result
        assert "#EF4444" in result  # Critical color
        assert "<span" in result
        
    def test_high_severity_badge(self):
        """Test rendering a high severity badge."""
        result = render_severity_badge("high")
        
        assert "HIGH" in result
        assert "#F97316" in result  # High color
        
    def test_medium_severity_badge(self):
        """Test rendering a medium severity badge."""
        result = render_severity_badge("medium")
        
        assert "MEDIUM" in result
        assert "#F59E0B" in result  # Medium color
        
    def test_low_severity_badge(self):
        """Test rendering a low severity badge."""
        result = render_severity_badge("low")
        
        assert "LOW" in result
        assert "#3B82F6" in result  # Low color
        
    def test_unknown_severity_badge(self):
        """Test rendering an unknown severity badge (default color)."""
        result = render_severity_badge("unknown")
        
        assert "UNKNOWN" in result
        assert "#64748B" in result  # Default gray color
        
    def test_case_insensitive_severity(self):
        """Test that severity is case insensitive."""
        result = render_severity_badge("CRITICAL")
        assert "CRITICAL" in result and "#EF4444" in result
        
        result = render_severity_badge("High")
        assert "HIGH" in result and "#F97316" in result


class TestIaCRouter:
    """Tests for the IaCRouter class."""
    
    @patch('app.OpenAI')
    def test_detect_format_terraform(self, mock_openai):
        """Test detecting Terraform format."""
        router = IaCRouter(client=mock_openai)
        
        terraform_code = """
        resource "aws_s3_bucket" "example" {
          bucket = "my-bucket"
        }
        """
        
        format_type, confidence = router.detect_format(terraform_code)
        
        assert format_type == IaCIFormat.TERRAFORM
        assert confidence >= 0.5
        
    @patch('app.OpenAI')
    def test_detect_format_cloudformation(self, mock_openai):
        """Test detecting CloudFormation format."""
        router = IaCRouter(client=mock_openai)
        
        cf_code = """
        AWSTemplateFormatVersion: '2010-09-09'
        Resources:
          MyBucket:
            Type: AWS::S3::Bucket
        """
        
        format_type, confidence = router.detect_format(cf_code)
        
        assert format_type == IaCIFormat.CLOUDFORMATION
        
    @patch('app.OpenAI')
    def test_detect_format_kubernetes(self, mock_openai):
        """Test detecting Kubernetes format."""
        router = IaCRouter(client=mock_openai)
        
        k8s_code = """
        apiVersion: v1
        kind: Pod
        metadata:
          name: test-pod
        """
        
        format_type, confidence = router.detect_format(k8s_code)
        
        assert format_type == IaCIFormat.KUBERNETES
        
    @patch('app.OpenAI')
    def test_detect_format_general(self, mock_openai):
        """Test detecting general code format."""
        router = IaCRouter(client=mock_openai)
        
        general_code = """
        def hello():
            print("Hello World")
        """
        
        format_type, confidence = router.detect_format(general_code)
        
        assert format_type == IaCIFormat.GENERAL


class TestSupervisorAgent:
    """Tests for the SupervisorAgent class."""
    
    @patch('app.OpenAI')
    def test_create_summary(self, mock_openai):
        """Test creating a summary of findings."""
        supervisor = SupervisorAgent(client=mock_openai)
        
        findings = [
            AuditFinding(domain=SecurityDomain.SECRETS, severity=Severity.CRITICAL, title="Critical 1"),
            AuditFinding(domain=SecurityDomain.SECRETS, severity=Severity.HIGH, title="High 1"),
            AuditFinding(domain=SecurityDomain.IAM, severity=Severity.CRITICAL, title="Critical 2"),
            AuditFinding(domain=SecurityDomain.IAM, severity=Severity.MEDIUM, title="Medium 1"),
        ]
        
        summary = supervisor._create_summary(findings)
        
        assert summary["total_findings"] == 4
        assert summary["severity_counts"]["critical"] == 2
        assert summary["severity_counts"]["high"] == 1
        assert summary["severity_counts"]["medium"] == 1
        assert summary["domain_counts"]["secrets"] == 2
        assert summary["domain_counts"]["iam"] == 2


class TestEnums:
    """Tests for enum values."""
    
    def test_ia_ci_format_values(self):
        """Test IaCIFormat enum values."""
        assert IaCIFormat.TERRAFORM == "terraform"
        assert IaCIFormat.CLOUDFORMATION == "cloudformation"
        assert IaCIFormat.KUBERNETES == "kubernetes"
        assert IaCIFormat.GENERAL == "general"
        
    def test_severity_values(self):
        """Test Severity enum values."""
        assert Severity.CRITICAL == "critical"
        assert Severity.HIGH == "high"
        assert Severity.MEDIUM == "medium"
        assert Severity.LOW == "low"
        
    def test_security_domain_values(self):
        """Test SecurityDomain enum values."""
        assert SecurityDomain.SECRETS == "secrets"
        assert SecurityDomain.IAM == "iam"
        assert SecurityDomain.NETWORK == "network"
        assert SecurityDomain.COMPLIANCE == "compliance"
        assert SecurityDomain.ENCRYPTION == "encryption"
        assert SecurityDomain.MISCONFIG == "misc"


class TestSyntaxErrors:
    """Tests to verify no syntax errors in critical functions."""
    
    def test_render_severity_badge_syntax(self):
        """Test that render_severity_badge doesn't have syntax errors."""
        # This will raise if there are syntax errors
        result = render_severity_badge("critical")
        assert result is not None
        
    def test_html_in_fstring(self):
        """Test that HTML with double quotes works in f-strings."""
        # Verify the HTML spans are properly formed
        result = render_severity_badge("high")
        assert '<span style="background-color: #F97316;' in result
        assert 'color: white' in result


class TestBuildArtifact:
    """Tests for the BuildArtifact dataclass."""
    
    def test_build_artifact_creation(self):
        """Test creating a build artifact."""
        from app import BuildArtifact
        
        artifact = BuildArtifact(
            build_number=15,
            name="Windows Installers",
            file_name="Automated-Cloud-Architecture-Setup.exe",
            download_url="build_15_Automated-Cloud-Architecture-Setup.exe",
            created_at="2024-01-15 10:30:00"
        )
        
        assert artifact.build_number == 15
        assert artifact.name == "Windows Installers"
        assert artifact.file_name == "Automated-Cloud-Architecture-Setup.exe"
        assert artifact.download_url == "build_15_Automated-Cloud-Architecture-Setup.exe"
        assert artifact.created_at == "2024-01-15 10:30:00"


class TestBuildArtifactsFunctions:
    """Tests for build artifacts utility functions."""
    
    def test_get_build_artifacts_returns_list(self):
        """Test that get_build_artifacts returns a list."""
        from app import get_build_artifacts
        
        artifacts = get_build_artifacts()
        assert isinstance(artifacts, list)
    
    def test_get_build_artifacts_returns_build_artifact_objects(self):
        """Test that get_build_artifacts returns BuildArtifact objects."""
        from app import get_build_artifacts, BuildArtifact
        
        artifacts = get_build_artifacts()
        assert len(artifacts) > 0
        for artifact in artifacts:
            assert isinstance(artifact, BuildArtifact)
            assert isinstance(artifact.build_number, int)
            assert isinstance(artifact.name, str)
            assert isinstance(artifact.file_name, str)
            assert isinstance(artifact.download_url, str)
            assert isinstance(artifact.created_at, str)
    
    def test_get_build_artifacts_has_multiple_builds(self):
        """Test that get_build_artifacts returns artifacts from multiple builds."""
        from app import get_build_artifacts
        
        artifacts = get_build_artifacts()
        build_numbers = set(artifact.build_number for artifact in artifacts)
        assert len(build_numbers) > 1  # Should have multiple build numbers
    
    def test_get_build_artifacts_groups_correctly(self):
        """Test that artifacts can be grouped by build number."""
        from app import get_build_artifacts
        
        artifacts = get_build_artifacts()
        build_groups = {}
        for artifact in artifacts:
            if artifact.build_number not in build_groups:
                build_groups[artifact.build_number] = []
            build_groups[artifact.build_number].append(artifact)
        
        # Each build should have at least one artifact
        for build_num, group_artifacts in build_groups.items():
            assert len(group_artifacts) > 0
            # All artifacts in a group should have the same build number
            for artifact in group_artifacts:
                assert artifact.build_number == build_num
    
    def test_get_artifact_data_returns_bytes(self):
        """Test that get_artifact_data returns bytes."""
        from app import get_artifact_data, BuildArtifact
        
        artifact = BuildArtifact(
            build_number=15,
            name="Test Platform",
            file_name="test.exe",
            download_url="test_url",
            created_at="2024-01-15 10:30:00"
        )
        
        data = get_artifact_data(artifact)
        assert isinstance(data, bytes)
    
    def test_get_artifact_data_contains_build_info(self):
        """Test that get_artifact_data contains build information."""
        from app import get_artifact_data, BuildArtifact
        
        artifact = BuildArtifact(
            build_number=42,
            name="Test Platform",
            file_name="test.exe",
            download_url="test_url",
            created_at="2024-01-15 10:30:00"
        )
        
        data = get_artifact_data(artifact)
        data_str = data.decode('utf-8')
        
        assert "42" in data_str  # Build number
        assert "test.exe" in data_str  # File name
        assert "Test Platform" in data_str  # Platform name
        assert "2024-01-15 10:30:00" in data_str  # Created at
        assert "SUCCESS" in data_str  # Status
    
    def test_get_artifact_data_includes_all_artifact_fields(self):
        """Test that get_artifact_data includes all artifact information."""
        from app import get_artifact_data, BuildArtifact
        
        artifact = BuildArtifact(
            build_number=100,
            name="Linux DEB & AppImage",
            file_name="automated-cloud-architecture_1.0.0_amd64.deb",
            download_url="build_100_automated.deb",
            created_at="2024-01-14 14:22:00"
        )
        
        data = get_artifact_data(artifact)
        data_str = data.decode('utf-8')
        
        # Verify all key fields are present
        assert "100" in data_str
        assert "Linux DEB & AppImage" in data_str
        assert "automated-cloud-architecture_1.0.0_amd64.deb" in data_str
        assert "2024-01-14 14:22:00" in data_str


class TestFastAPIApp:
    """Tests for the FastAPI Vercel entrypoint and endpoints."""

    def test_top_level_app_export(self):
        """Test that app.py exports a top-level FastAPI instance named app."""
        from fastapi import FastAPI
        import app as app_module

        assert hasattr(app_module, "app")
        assert isinstance(app_module.app, FastAPI)

    def test_index_returns_html(self):
        """Test that GET / renders the web UI."""
        from fastapi.testclient import TestClient
        from app import app

        client = TestClient(app)
        response = client.get("/")

        assert response.status_code == 200
        assert "text/html" in response.headers["content-type"]
        assert "IaC Security Audit Pipeline" in response.text

    def test_health_endpoint(self, monkeypatch):
        """Test GET /api/health reports status and mode."""
        from fastapi.testclient import TestClient
        from app import app

        monkeypatch.setenv("OPENAI_API_KEY", "")
        client = TestClient(app)
        response = client.get("/api/health")

        assert response.status_code == 200
        payload = response.json()
        assert payload["status"] == "ok"
        assert payload["mode"] == "demo"

    def test_audit_empty_code_returns_400(self):
        """Test POST /api/audit rejects empty or whitespace-only code."""
        from fastapi.testclient import TestClient
        from app import app

        client = TestClient(app)
        response = client.post("/api/audit", json={"code": "   "})

        assert response.status_code == 400

    def test_audit_demo_mode_formats(self, monkeypatch):
        """Test POST /api/audit in demo mode for Terraform, CloudFormation, and Kubernetes."""
        from fastapi.testclient import TestClient
        from app import app

        monkeypatch.setenv("OPENAI_API_KEY", "")
        client = TestClient(app)

        samples = {
            "terraform": 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\ncidr_blocks = ["0.0.0.0/0"]',
            "cloudformation": "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  MySG:\n    Type: AWS::EC2::SecurityGroup",
            "kubernetes": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo\nspec:\n  privileged: true",
        }

        for expected_format, sample_code in samples.items():
            response = client.post("/api/audit", json={"code": sample_code})
            assert response.status_code == 200
            data = response.json()
            assert data["mode"] == "demo"
            assert data["detected_format"] == expected_format
            assert isinstance(data["findings"], list) and len(data["findings"]) >= 1
            assert isinstance(data["workers"], list) and len(data["workers"]) >= 1
            assert "total_findings" in data["summary"]
            assert isinstance(data["report"], str) and len(data["report"]) > 0

    def test_artifacts_endpoints(self):
        """Test listing and downloading simulated build artifacts."""
        from fastapi.testclient import TestClient
        from app import app

        client = TestClient(app)
        list_res = client.get("/api/artifacts")
        assert list_res.status_code == 200
        artifacts = list_res.json()
        assert len(artifacts) == 5

        dl_res = client.get("/api/artifacts/15/Automated-Cloud-Architecture-Setup.exe")
        assert dl_res.status_code == 200
        assert "attachment" in dl_res.headers.get("content-disposition", "")
        assert b"Build #15 Artifact" in dl_res.content

        missing_res = client.get("/api/artifacts/999/nonexistent.exe")
        assert missing_res.status_code == 404


if __name__ == "__main__":
    pytest.main([__file__, "-v"])