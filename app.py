import os
import re
import json
import time
from datetime import datetime
from typing import Dict, List, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from enum import Enum

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, Response
from openai import OpenAI
from pydantic import BaseModel

from ui import INDEX_HTML
from secagents_a2a import (
    SecAgentsA2AError,
    a2a_findings_to_audit_dicts,
    discover_agent_card,
    is_secagents_configured,
    send_a2a_assessment,
)

# Load environment
load_dotenv()

# ============================================================================
# Constants & Configuration
# ============================================================================
API_KEY = os.getenv("OPENAI_API_KEY", "")
BASE_URL = os.getenv("OPENAI_BASE_URL", "https://openrouter.ai/api/v1")
MODEL_NAME = os.getenv("MODEL_NAME", "openrouter/free")

# Color Palette (WCAG AA compliant)
COLORS = {
    "background": "#0F172A",
    "surface": "#1E293B",
    "primary": "#3B82F6",
    "secondary": "#64748B",
    "success": "#22C55E",
    "warning": "#F59E0B",
    "critical": "#EF4444",
    "info": "#3B82F6",
    "text_primary": "#F1F5F9",
    "text_secondary": "#94A3B8",
}


def _enum_str(value: str | Enum) -> str:
    """Normalize Enum or string values to plain strings."""
    return value.value if isinstance(value, Enum) else str(value)


def _get_api_key() -> str:
    """Read current API key from environment with module constant fallback."""
    env_val = os.getenv("OPENAI_API_KEY")
    return env_val if env_val is not None else API_KEY


def _get_base_url() -> str:
    """Read current base URL from environment with module constant fallback."""
    return os.getenv("OPENAI_BASE_URL", BASE_URL)


def _get_model_name(provider: Optional[str] = None) -> str:
    """Resolve model name for the selected provider."""
    configured = os.getenv("MODEL_NAME", MODEL_NAME)
    if provider == "openai" and configured.startswith("openrouter/"):
        return os.getenv("OPENAI_MODEL_NAME", "gpt-4o-mini")
    return configured


def is_live_mode() -> bool:
    """Return True when a non-placeholder API key is configured."""
    key = _get_api_key().strip()
    return bool(key) and not key.startswith("your-")


# ============================================================================
# Enums & Data Models
# ============================================================================
class IaCIFormat(str, Enum):
    TERRAFORM = "terraform"
    CLOUDFORMATION = "cloudformation"
    KUBERNETES = "kubernetes"
    GENERAL = "general"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class SecurityDomain(str, Enum):
    SECRETS = "secrets"
    IAM = "iam"
    NETWORK = "network"
    COMPLIANCE = "compliance"
    ENCRYPTION = "encryption"
    MISCONFIG = "misc"


@dataclass
class AuditFinding:
    domain: str
    severity: str
    title: str
    description: str = ""
    line_number: Optional[int] = None
    code_snippet: Optional[str] = None
    remediation: Optional[str] = None
    cis_reference: Optional[str] = None

    def to_dict(self) -> Dict:
        return {
            "domain": _enum_str(self.domain),
            "severity": _enum_str(self.severity).lower(),
            "title": self.title,
            "description": self.description,
            "line_number": self.line_number,
            "code_snippet": self.code_snippet,
            "remediation": self.remediation,
            "cis_reference": self.cis_reference,
        }


@dataclass
class WorkerResult:
    worker_name: str
    findings: List[AuditFinding]
    status: str
    execution_time: float = 0.0

    def to_dict(self) -> Dict:
        return {
            "worker_name": self.worker_name,
            "findings": [f.to_dict() for f in self.findings],
            "status": self.status,
            "execution_time": round(self.execution_time, 3),
        }


@dataclass
class BuildArtifact:
    build_number: int
    name: str
    file_name: str
    download_url: str
    created_at: str

    def to_dict(self) -> Dict:
        return {
            "build_number": self.build_number,
            "name": self.name,
            "file_name": self.file_name,
            "download_url": self.download_url,
            "created_at": self.created_at,
        }


class AuditRequest(BaseModel):
    code: str
    provider: Optional[str] = None
    include_secagents: bool = False


class A2AAuditRequest(BaseModel):
    code: Optional[str] = None
    repo_url: Optional[str] = None
    filename: Optional[str] = None
    demo_mode: bool = False


def get_build_artifacts() -> List[BuildArtifact]:
    """Simulate fetching build artifacts from CI/CD (e.g., GitHub Actions)."""
    return [
        BuildArtifact(
            build_number=15,
            name="Windows Installers",
            file_name="Automated-Cloud-Architecture-Setup.exe",
            download_url="build_15_Automated-Cloud-Architecture-Setup.exe",
            created_at="2024-01-15 10:30:00",
        ),
        BuildArtifact(
            build_number=15,
            name="Windows Installers",
            file_name="Automated-Cloud-Architecture-Setup.msi",
            download_url="build_15_Automated-Cloud-Architecture-Setup.msi",
            created_at="2024-01-15 10:30:00",
        ),
        BuildArtifact(
            build_number=14,
            name="Linux DEB & AppImage",
            file_name="automated-cloud-architecture_1.0.0_amd64.deb",
            download_url="build_14_automated-cloud-architecture_1.0.0_amd64.deb",
            created_at="2024-01-14 14:22:00",
        ),
        BuildArtifact(
            build_number=14,
            name="Linux DEB & AppImage",
            file_name="Automated-Cloud-Architecture-1.0.0.AppImage",
            download_url="build_14_Automated-Cloud-Architecture-1.0.0.AppImage",
            created_at="2024-01-14 14:22:00",
        ),
        BuildArtifact(
            build_number=13,
            name="macOS DMG",
            file_name="Automated-Cloud-Architecture-1.0.0.dmg",
            download_url="build_13_Automated-Cloud-Architecture-1.0.0.dmg",
            created_at="2024-01-13 09:15:00",
        ),
    ]


def get_artifact_data(artifact: BuildArtifact) -> bytes:
    """Generate mock binary data for download simulation."""
    mock_content = f"""Build #{artifact.build_number} Artifact
Name: {artifact.file_name}
Platform: {artifact.name}
Created: {artifact.created_at}
Status: SUCCESS

This is a simulated build artifact download.
In production, this would contain the actual binary package.
"""
    return mock_content.encode("utf-8")


# ============================================================================
# IaC Router - Format Detection
# ============================================================================
class IaCRouter:
    """Router Agent that classifies IaC code format and routes to specialized workers."""

    SYSTEM_PROMPT = """You are an IaC Format Router Agent. Your job is to analyze the provided code and determine its format:
    - Terraform (.tf files): Resource blocks with HCL syntax, providers, resources
    - CloudFormation (.yaml/.json): AWSTemplateFormatVersion, Resources, Mappings sections
    - Kubernetes (.yaml): Kind, apiVersion, metadata, spec fields
    - General: Any other code

    Return ONLY a JSON object with: {"format": "terraform|cloudformation|kubernetes|general", "confidence": 0.0-1.0}
    """

    def __init__(self, client: OpenAI):
        self.client = client

    def detect_format(self, code: str) -> tuple[IaCIFormat, float]:
        """Detect IaC format using pattern matching."""
        terraform_patterns = [
            r'resource\s+"?\w+"?\s+"?\w+"?',
            r'provider\s+"?\w+"?',
            r'output\s+"?\w+"?',
            r'variable\s+"?\w+"?',
            r'\$\{[^}]+\}',
        ]

        cf_patterns = [
            r'AWSTemplateFormatVersion',
            r'Mappings:',
            r'Parameters:',
            r'Outputs:',
            r'AWS::\w+::',
        ]

        k8s_patterns = [
            r'apiVersion:\s+(?:v\d+|k8s\.io|apps/v1|batch/v1)',
            r'kind:\s+',
            r'metadata:',
            r'spec:',
            r'---\s*\napiVersion:',
        ]

        scores = {
            IaCIFormat.TERRAFORM: 0,
            IaCIFormat.CLOUDFORMATION: 0,
            IaCIFormat.KUBERNETES: 0,
        }

        for pattern in terraform_patterns:
            if re.search(pattern, code, re.IGNORECASE):
                scores[IaCIFormat.TERRAFORM] += 1

        for pattern in cf_patterns:
            if re.search(pattern, code, re.IGNORECASE):
                scores[IaCIFormat.CLOUDFORMATION] += 1

        for pattern in k8s_patterns:
            if re.search(pattern, code, re.IGNORECASE):
                scores[IaCIFormat.KUBERNETES] += 1

        if all(score == 0 for score in scores.values()):
            return IaCIFormat.GENERAL, 0.5

        best_format = max(scores, key=scores.get)
        confidence = scores[best_format] / max(scores.values())

        if confidence < 0.3:
            return IaCIFormat.GENERAL, confidence

        return best_format, confidence


# ============================================================================
# Security Workers - Parallel Analysis Agents
# ============================================================================
class SecurityWorker:
    """Specialized worker agents for parallel security analysis."""

    def __init__(self, name: str, system_prompt: str, domain: str):
        self.name = name
        self.system_prompt = system_prompt
        self.domain = domain

    def analyze(
        self,
        client: OpenAI,
        code: str,
        model_name: Optional[str] = None,
    ) -> AuditFinding | List[AuditFinding]:
        """Analyze code for security issues."""
        try:
            response = client.chat.completions.create(
                model=model_name or _get_model_name(),
                messages=[
                    {"role": "system", "content": self.system_prompt},
                    {"role": "user", "content": f"Code to analyze:\n\n```\n{code[:10000]}```"},
                ],
                temperature=0.1,
                max_tokens=2000,
            )

            content = response.choices[0].message.content or ""
            return self._parse_findings(content)
        except Exception as e:
            return AuditFinding(
                domain=_enum_str(self.domain),
                severity="low",
                title=f"Analysis Error: {self.name}",
                description=str(e),
            )

    def _parse_findings(self, content: str) -> List[AuditFinding]:
        """Parse LLM output into structured findings."""
        findings: List[AuditFinding] = []
        default_domain = _enum_str(self.domain)

        json_match = re.search(r'\[[\s\S]*\]', content)
        if json_match:
            try:
                data = json.loads(json_match.group(0))
                for item in data if isinstance(data, list) else [data]:
                    findings.append(
                        AuditFinding(
                            domain=_enum_str(item.get("domain", default_domain)),
                            severity=str(item.get("severity", "medium")).lower(),
                            title=item.get("title", "Finding"),
                            description=item.get("description", ""),
                            line_number=item.get("line_number"),
                            code_snippet=item.get("code_snippet"),
                            remediation=item.get("remediation"),
                            cis_reference=item.get("cis_reference"),
                        )
                    )
                return findings
            except json.JSONDecodeError:
                pass

        for match in re.finditer(
            r'([**]*)(Critical|High|Medium|Low)[**]*[:\s]+(.+?)(?:\n|$)',
            content,
            re.IGNORECASE,
        ):
            findings.append(
                AuditFinding(
                    domain=default_domain,
                    severity=match.group(2).lower(),
                    title=f"Issue in {default_domain}",
                    description=match.group(3).strip()[:500],
                )
            )

        if not findings:
            findings.append(
                AuditFinding(
                    domain=default_domain,
                    severity="low",
                    title=f"{default_domain.title()} Review",
                    description="No critical issues found in this domain.",
                )
            )

        return findings


# ============================================================================
# Create Specialized Workers Based on IaC Format
# ============================================================================
WORKERS = {
    IaCIFormat.TERRAFORM: [
        SecurityWorker(
            "Secrets Scanner",
            """You are a Terraform Security Specialist focusing on secrets detection.
        Look for hardcoded credentials, API keys, passwords, tokens in the Terraform code.
        Search for: aws_access_key, aws_secret_key, private_key, password, token, api_key, secret, key

        Return findings as JSON array: [{"severity": "high|critical|medium", "title": "...", "description": "...", "line_number": N, "remediation": "..."}]""",
            SecurityDomain.SECRETS,
        ),
        SecurityWorker(
            "IAM Analyzer",
            """You are a Terraform IAM Security Specialist focusing on privilege escalation risks.
        Analyze IAM policies, roles, and permissions for:
        - Wildcard actions (*)
        - Full administrative access ( AdministratorAccess, poweruser )
        - Resource-level permissions set to "*"
        - Inline policies with excessive permissions

        Return findings as JSON array with severity, title, description, line_number, and remediation.""",
            SecurityDomain.IAM,
        ),
        SecurityWorker(
            "Network Security",
            """You are a Terraform Network Security Specialist.
        Analyze security groups, network ACLs, and firewall rules for:
        - Open inbound ports to 0.0.0.0/0 (especially 22, 3389, 5432)
        - Unrestricted egress rules
        - Insecure CIDR blocks
        - Publicly exposed resources

        Return findings as JSON array.""",
            SecurityDomain.NETWORK,
        ),
        SecurityWorker(
            "Compliance Mapper",
            """You are a Terraform Compliance Specialist mapping to CIS Benchmarks.
        Check against CIS AWS Foundation/Foundational Best Practices for:
        - S3 bucket public access settings
        - VPC flow logs enabled
        - CloudTrail logging
        - RDS encryption
        - IAM password policy

        Return findings with CIS benchmark references like "CIS 2.1.1", "CIS 1.5", etc.""",
            SecurityDomain.COMPLIANCE,
        ),
        SecurityWorker(
            "Encryption Checker",
            """You are a Terraform Encryption Specialist.
        Verify encryption at rest and in transit:
        - S3 buckets with server-side encryption
        - RDS instances with storage encryption
        - EBS volumes with encryption
        - KMS keys properly configured
        - TLS settings for load balancers

        Return findings as JSON array.""",
            SecurityDomain.ENCRYPTION,
        ),
        SecurityWorker(
            "Misconfig Detector",
            """You are a Terraform Configuration Specialist detecting common misconfigurations.
        Check for:
        - Unbound variables (missing defaults)
        - Hardcoded regions/availability zones
        - Disabled logging/monitoring
        - Missing tags/labels
        - Insecure default values

        Return findings as JSON array with severity, title, and line_number.""",
            SecurityDomain.MISCONFIG,
        ),
    ],
    IaCIFormat.CLOUDFORMATION: [
        SecurityWorker(
            "Secrets Scanner",
            """You are a CloudFormation Security Specialist detecting secrets.
        Look for hardcoded credentials in Parameters, Mappings, and Resources.
        Check for: AWS::SecretsManager, AWS::SSM, Secrets in plain text.""",
            SecurityDomain.SECRETS,
        ),
        SecurityWorker(
            "IAM Analyzer",
            """You are a CloudFormation IAM Specialist.
        Analyze IAM policies, roles, instance profiles for excessive permissions.
        Check for: Wildcard resources, PassRole dangers, AssumeRole risks.""",
            SecurityDomain.IAM,
        ),
        SecurityWorker(
            "Resources Exposure",
            """You are a CloudFormation Network Security Specialist.
        Analyze security groups, network ACLs, load balancers for exposure risks.
        Check for: 0.0.0.0/0 ingress, public IPs, unencrypted connections.""",
            SecurityDomain.NETWORK,
        ),
        SecurityWorker(
            "Compliance & Governance",
            """You are a CloudFormation Compliance Specialist.
        Map to NIST 800-53, CIS benchmarks for:
        - Logging requirements (CloudTrail, Config)
        - Backup policies
        - Access controls
        - Data protection requirements.""",
            SecurityDomain.COMPLIANCE,
        ),
    ],
    IaCIFormat.KUBERNETES: [
        SecurityWorker(
            "Secrets Scanner",
            """You are a Kubernetes Security Specialist detecting secrets and sensitive data.
        Look for:
        - Hardcoded secrets in ConfigMaps/Deployments
        - Base64 encoded credentials (decode them)
        - Service account tokens exposed
        - Docker registry credentials in plain text

        Check all YAML documents in the file.""",
            SecurityDomain.SECRETS,
        ),
        SecurityWorker(
            "IAM & RBAC",
            """You are a Kubernetes RBAC Security Specialist.
        Analyze RoleBindings, ClusterRoles, ServiceAccounts for:
        - Cluster-admin assignments
        - Wildcard permissions (verbs: ["*"])
        - ServiceAccount default token exposures
        - Excessive namespace access

        Return structured findings.""",
            SecurityDomain.IAM,
        ),
        SecurityWorker(
            "Network Security",
            """You are a Kubernetes Network Security Specialist.
        Analyze NetworkPolicies, Services, Ingress for:
        - Default allow policies (podSelector: {})
        - Open ingress to world (0.0.0.0/0)
        - Missing network policies
        - Exposed ports (22, 80, 443, 3306)

        Return findings with Kubernetes-specific guidance.""",
            SecurityDomain.NETWORK,
        ),
        SecurityWorker(
            "Pod Security",
            """You are a Kubernetes Pod Security Specialist.
        Analyze Deployments, StatefulSets, DaemonSets for:
        - Privileged containers
        - HostPID, HostIPC, HostNetwork access
        - Read-only root filesystem
        - Running as root
        - Dangerous capabilities (SYS_ADMIN, NET_ADMIN)

        Follow Kubernetes Pod Security Standards (PSS).""",
            SecurityDomain.COMPLIANCE,
        ),
    ],
    IaCIFormat.GENERAL: [
        SecurityWorker(
            "Code Review",
            """You are a General Code Security Specialist.
        Perform basic security review for:
        - Hardcoded secrets
        - SQL injection patterns
        - Command injection patterns
        - Weak cryptographic functions

        Return findings with general best practices.""",
            SecurityDomain.MISCONFIG,
        ),
    ],
}


# ============================================================================
# Supervisor Agent - Aggregation & Report Generation
# ============================================================================
class SupervisorAgent:
    """Supervisor that aggregates worker findings and generates comprehensive reports."""

    SYSTEM_PROMPT = """You are a Senior Security Architect Supervisor. Your job is to:
    1. Aggregate findings from multiple security worker agents
    2. Prioritize and deduplicate findings
    3. Generate a comprehensive security audit report
    4. Provide actionable remediation guidance
    5. Map findings to compliance frameworks (CIS, NIST, etc.)

    Produce a detailed markdown report with:
    - Severity summary (critical/high/medium/low counts)
    - Findings organized by security domain
    - Code snippets showing issues
    - Remediation steps with example code
    - Compliance references where applicable

    Be thorough, professional, and actionable."""

    def __init__(self, client: OpenAI):
        self.client = client

    def generate_report(
        self,
        code: str,
        format: IaCIFormat,
        results: List[WorkerResult],
        model_name: Optional[str] = None,
    ) -> str:
        """Generate comprehensive audit report."""
        all_findings: List[AuditFinding] = []
        for result in results:
            all_findings.extend(
                result.findings if isinstance(result.findings, list) else [result.findings]
            )

        summary = self._create_summary(all_findings)
        formatted_findings = [f.to_dict() for f in all_findings]

        try:
            response = self.client.chat.completions.create(
                model=model_name or _get_model_name(),
                messages=[
                    {"role": "system", "content": self.SYSTEM_PROMPT},
                    {
                        "role": "user",
                        "content": (
                            f"Format: {format.value}\n"
                            f"Total Findings: {len(all_findings)}\n"
                            f"Summary: {json.dumps(summary, indent=2)}\n\n"
                            f"All Findings: {json.dumps(formatted_findings, indent=2)}\n\n"
                            f"Code Analyzed: {code[:15000]}"
                        ),
                    },
                ],
                temperature=0.2,
                max_tokens=4000,
            )
            return response.choices[0].message.content or self._generate_simple_report(
                all_findings, format
            )
        except Exception:
            return self._generate_simple_report(all_findings, format)

    def _create_summary(self, findings: List[AuditFinding]) -> Dict:
        """Create severity and domain summary."""
        severity_counts = {s.value: 0 for s in Severity}
        domain_counts: Dict[str, int] = {}

        for f in findings:
            sev = _enum_str(f.severity).lower()
            dom = _enum_str(f.domain)
            if sev in severity_counts:
                severity_counts[sev] += 1
            domain_counts[dom] = domain_counts.get(dom, 0) + 1

        return {
            "severity_counts": severity_counts,
            "domain_counts": domain_counts,
            "total_findings": len(findings),
        }

    def _generate_simple_report(self, findings: List[AuditFinding], format: IaCIFormat) -> str:
        """Fallback report generation."""
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            sev = _enum_str(f.severity).lower()
            if sev in severity_counts:
                severity_counts[sev] += 1

        report = f"""# 🔐 IaC Security Audit Report

**Format:** {format.value.title()}  
**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  
**Total Findings:** {len(findings)}

## 📊 Severity Summary

| Severity | Count |
|----------|-------|
| Critical | {severity_counts['critical']} |
| High | {severity_counts['high']} |
| Medium | {severity_counts['medium']} |
| Low | {severity_counts['low']} |
"""

        for finding in findings[:50]:
            sev_label = _enum_str(finding.severity).upper()
            domain_label = _enum_str(finding.domain)
            report += f"""

## {sev_label}: {finding.title}

**Domain:** {domain_label}

{finding.description}

{f'**Line:** {finding.line_number}' if finding.line_number else ''}

{f'**Code:**\n```\n{finding.code_snippet}\n```' if finding.code_snippet else ''}

{f'**Remediation:**\n{finding.remediation}' if finding.remediation else ''}
"""

        return report


# ============================================================================
# Client, Execution & Demo Mode Helpers
# ============================================================================
def get_client(provider: Optional[str] = None) -> OpenAI:
    """Create an OpenAI-compatible client for the chosen provider."""
    api_key = _get_api_key()
    use_default_openai = provider == "openai"
    base_url = None if use_default_openai else _get_base_url()
    if not is_live_mode():
        base_url = None
    return OpenAI(
        api_key=api_key or "demo-key",
        base_url=base_url,
        timeout=30.0,
    )


def _execute_worker(
    worker: SecurityWorker,
    client: OpenAI,
    code: str,
    model_name: Optional[str] = None,
) -> WorkerResult:
    """Run a single worker and measure its own execution duration."""
    start_time = time.perf_counter()
    try:
        findings = worker.analyze(client, code, model_name=model_name)
        execution_time = time.perf_counter() - start_time
        return WorkerResult(
            worker_name=worker.name,
            findings=findings if isinstance(findings, list) else [findings],
            status="completed",
            execution_time=execution_time,
        )
    except Exception as e:
        execution_time = time.perf_counter() - start_time
        return WorkerResult(
            worker_name=worker.name,
            findings=[
                AuditFinding(
                    domain=_enum_str(worker.domain),
                    severity="low",
                    title="Analysis Failed",
                    description=str(e),
                )
            ],
            status="failed",
            execution_time=execution_time,
        )


def run_parallel_analysis(
    client: OpenAI,
    code: str,
    format: IaCIFormat,
    model_name: Optional[str] = None,
) -> tuple[List[WorkerResult], str]:
    """Run parallel security analysis across specialized workers."""
    workers = WORKERS.get(format, WORKERS[IaCIFormat.GENERAL])
    supervisor = SupervisorAgent(client)
    results: List[WorkerResult] = []

    with ThreadPoolExecutor(max_workers=len(workers)) as executor:
        futures = [
            executor.submit(_execute_worker, worker, client, code, model_name)
            for worker in workers
        ]
        for future in as_completed(futures):
            results.append(future.result())

    report = supervisor.generate_report(code, format, results, model_name=model_name)
    return results, report


def _find_line_match(lines: List[str], pattern: str) -> tuple[Optional[int], Optional[str]]:
    """Return 1-based line number and trimmed snippet for the first regex match."""
    compiled = re.compile(pattern, re.IGNORECASE)
    for idx, line in enumerate(lines, start=1):
        if compiled.search(line):
            return idx, line.strip()
    return None, None


def run_demo_analysis(code: str, detected_format: IaCIFormat) -> tuple[List[WorkerResult], str]:
    """Run deterministic pattern-based security checks when OPENAI_API_KEY is not set."""
    start_time = time.perf_counter()
    lines = code.splitlines()
    results: List[WorkerResult] = []

    secret_line, secret_snippet = _find_line_match(
        lines,
        r'(access_key|secret_key|password|api_key|api_token|private_key|token)\s*[:=]\s*["\'][^"\']+["\']',
    )
    if secret_line is not None:
        results.append(
            WorkerResult(
                worker_name="Demo Mode - Secrets Scanner",
                findings=[
                    AuditFinding(
                        domain=SecurityDomain.SECRETS.value,
                        severity=Severity.CRITICAL.value,
                        title="Hardcoded Credential or Secret Detected",
                        description="Demo mode detected a plaintext credential, password, or token assignment in the configuration.",
                        line_number=secret_line,
                        code_snippet=secret_snippet,
                        remediation="Move secrets to environment variables, AWS Secrets Manager, or a dedicated vault.",
                        cis_reference="CWE-798 / CIS 2.1",
                    )
                ],
                status="demo",
                execution_time=time.perf_counter() - start_time,
            )
        )

    iam_line, iam_snippet = _find_line_match(
        lines,
        r'(Action\s*[:=]\s*["\']\*["\']|AdministratorAccess|verbs:\s*\[\s*["\']\*["\']\s*\]|cluster-admin)',
    )
    if iam_line is not None:
        results.append(
            WorkerResult(
                worker_name="Demo Mode - IAM Analyzer",
                findings=[
                    AuditFinding(
                        domain=SecurityDomain.IAM.value,
                        severity=Severity.HIGH.value,
                        title="Overly Permissive Wildcard or Admin Privilege",
                        description="Demo mode detected wildcard actions or administrative privileges violating least-privilege principles.",
                        line_number=iam_line,
                        code_snippet=iam_snippet,
                        remediation="Scope IAM actions and resources explicitly to only the minimum permissions required.",
                        cis_reference="CIS AWS 1.16 / NIST AC-2",
                    )
                ],
                status="demo",
                execution_time=time.perf_counter() - start_time,
            )
        )

    net_line, net_snippet = _find_line_match(lines, r'0\.0\.0\.0/0')
    if net_line is not None:
        results.append(
            WorkerResult(
                worker_name="Demo Mode - Network Security",
                findings=[
                    AuditFinding(
                        domain=SecurityDomain.NETWORK.value,
                        severity=Severity.HIGH.value,
                        title="Unrestricted Public Ingress (0.0.0.0/0)",
                        description="Demo mode detected an ingress rule allowing unrestricted traffic from the entire internet.",
                        line_number=net_line,
                        code_snippet=net_snippet,
                        remediation="Restrict CIDR blocks to trusted corporate IP ranges or private VPC subnets.",
                        cis_reference="CIS AWS 5.2 / NIST SC-7",
                    )
                ],
                status="demo",
                execution_time=time.perf_counter() - start_time,
            )
        )

    priv_line, priv_snippet = _find_line_match(
        lines,
        r'(privileged\s*:\s*true|encrypted\s*[:=]\s*false|aws_s3_bucket)',
    )
    if priv_line is not None:
        is_priv = bool(priv_snippet and "privileged" in priv_snippet.lower())
        results.append(
            WorkerResult(
                worker_name="Demo Mode - Compliance & Encryption",
                findings=[
                    AuditFinding(
                        domain=(
                            SecurityDomain.COMPLIANCE.value
                            if is_priv
                            else SecurityDomain.ENCRYPTION.value
                        ),
                        severity=Severity.HIGH.value if is_priv else Severity.MEDIUM.value,
                        title=(
                            "Privileged Container Configuration"
                            if is_priv
                            else "Verify Server-Side Encryption & Public Access Controls"
                        ),
                        description=(
                            "Demo mode detected a container running with privileged: true."
                            if is_priv
                            else "Demo mode flagged storage/encryption resource for explicit encryption-at-rest verification."
                        ),
                        line_number=priv_line,
                        code_snippet=priv_snippet,
                        remediation=(
                            "Set privileged: false and drop unnecessary Linux capabilities."
                            if is_priv
                            else "Enable server-side encryption (AES256 or KMS) and block public access."
                        ),
                        cis_reference="CIS K8s 5.2.1" if is_priv else "CIS AWS 2.1.1",
                    )
                ],
                status="demo",
                execution_time=time.perf_counter() - start_time,
            )
        )

    if not results:
        results.append(
            WorkerResult(
                worker_name="Demo Mode - General Review",
                findings=[
                    AuditFinding(
                        domain=SecurityDomain.MISCONFIG.value,
                        severity=Severity.LOW.value,
                        title="No Common Insecure Patterns Matched (Demo Mode)",
                        description="Configure OPENAI_API_KEY in Vercel environment variables for full multi-agent LLM security analysis.",
                        remediation="Add OPENAI_API_KEY to enable live AI workers.",
                    )
                ],
                status="demo",
                execution_time=time.perf_counter() - start_time,
            )
        )

    all_findings = [f for r in results for f in r.findings]
    supervisor = SupervisorAgent(get_client())
    report = (
        "> **Demo Mode:** Configure `OPENAI_API_KEY` for live multi-agent AI analysis.\n\n"
        + supervisor._generate_simple_report(all_findings, detected_format)
    )
    return results, report


def render_severity_badge(severity: str) -> str:
    """Render severity badge CSS."""
    colors = {
        "critical": "#EF4444",
        "high": "#F97316",
        "medium": "#F59E0B",
        "low": "#3B82F6",
    }
    color = colors.get(severity.lower(), "#64748B")
    return f"""
    <span style="background-color: {color}; color: white; padding: 0.25rem 0.75rem;border-radius: 9999px; font-size: 0.8rem; font-weight: 500;">
        {severity.upper()}</span>
    """


# ============================================================================
# FastAPI Application (Vercel Python Entrypoint)
# ============================================================================
app = FastAPI(
    title="IaC Security Audit Pipeline",
    description="Multi-Agent AI Security Analysis for Terraform, CloudFormation, and Kubernetes",
    version="1.0.0",
)


@app.get("/", response_class=HTMLResponse)
def read_index() -> HTMLResponse:
    """Serve the interactive web UI."""
    return HTMLResponse(content=INDEX_HTML)


@app.get("/api/health")
def health_check() -> Dict:
    """Report server readiness and whether live AI or demo mode is active."""
    base_url = _get_base_url().lower()
    default_provider = "openrouter" if "openrouter" in base_url else "openai"
    return {
        "status": "ok",
        "mode": "live" if is_live_mode() else "demo",
        "default_provider": default_provider,
        "model": _get_model_name(default_provider),
        "secagents_a2a_configured": is_secagents_configured(),
    }


@app.get("/api/a2a/card")
def get_a2a_agent_card() -> Dict:
    """Discover the SecAgents A2A v1.0 Agent Card from /.well-known/agent-card.json."""
    try:
        return discover_agent_card()
    except SecAgentsA2AError as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Failed to discover SecAgents A2A Agent Card: {exc}",
        ) from exc


@app.post("/api/audit")
def run_audit(request: AuditRequest) -> Dict:
    """Classify IaC code and run security audit workers."""
    code = request.code or ""
    if not code.strip():
        raise HTTPException(
            status_code=400,
            detail="Please upload a file or paste code to analyze.",
        )

    provider = request.provider if request.provider in ("openrouter", "openai") else None
    client = get_client(provider=provider)
    router = IaCRouter(client)
    detected_format, confidence = router.detect_format(code)

    if is_live_mode():
        mode = "live"
        results, report = run_parallel_analysis(
            client,
            code,
            detected_format,
            model_name=_get_model_name(provider),
        )
    else:
        mode = "demo"
        results, report = run_demo_analysis(code, detected_format)

    secagents_meta: Optional[Dict] = None
    if request.include_secagents:
        if not is_secagents_configured():
            secagents_meta = {
                "status": "skipped",
                "reason": "SECAGENTS_API_KEY is not configured",
            }
            report = (
                f"{report}\n\n---\n\n"
                "> **SecAgents A2A:** Skipped because `SECAGENTS_API_KEY` is not configured.\n"
            )
        else:
            start_time = time.perf_counter()
            try:
                a2a_res = send_a2a_assessment(
                    code=code,
                    filename=f"input.{detected_format.value}",
                    timeout=120.0,
                    max_attempts=2,
                    retry_base_delay=5.0,
                )
                elapsed = time.perf_counter() - start_time
                a2a_summary = a2a_res.get("summary", {})
                a2a_finding_dicts = a2a_findings_to_audit_dicts(
                    a2a_summary,
                    a2a_res.get("structured_data"),
                )
                a2a_findings = [
                    AuditFinding(
                        domain=item["domain"],
                        severity=item["severity"],
                        title=item["title"],
                        description=item["description"],
                        line_number=item.get("line_number"),
                        code_snippet=item.get("code_snippet"),
                        remediation=item.get("remediation"),
                        cis_reference=item.get("cis_reference"),
                    )
                    for item in a2a_finding_dicts
                ]
                results.append(
                    WorkerResult(
                        worker_name="SecAgents A2A Agent",
                        findings=a2a_findings,
                        status="completed",
                        execution_time=elapsed,
                    )
                )
                a2a_md = str(a2a_res.get("markdown") or "").strip()
                if a2a_md:
                    report = f"{report}\n\n---\n\n## SecAgents A2A Deep Assessment\n\n{a2a_md}\n"
                secagents_meta = {
                    "status": "completed",
                    "protocol": a2a_res.get("protocol", "a2a-1.0"),
                    "task_id": a2a_res.get("task_id", ""),
                    "overall_risk": a2a_summary.get("overall_risk", "UNKNOWN"),
                    "summary": a2a_summary,
                }
            except Exception as exc:
                elapsed = time.perf_counter() - start_time
                results.append(
                    WorkerResult(
                        worker_name="SecAgents A2A Agent",
                        findings=[],
                        status="failed",
                        execution_time=elapsed,
                    )
                )
                secagents_meta = {
                    "status": "error",
                    "error": str(exc),
                }

    all_findings: List[AuditFinding] = []
    for res in results:
        all_findings.extend(res.findings)

    supervisor = SupervisorAgent(client)
    summary = supervisor._create_summary(all_findings)

    response_payload: Dict = {
        "mode": mode,
        "detected_format": detected_format.value,
        "confidence": round(confidence, 4),
        "summary": summary,
        "workers": [r.to_dict() for r in results],
        "findings": [f.to_dict() for f in all_findings],
        "report": report,
    }
    if secagents_meta is not None:
        response_payload["secagents_a2a"] = secagents_meta
    return response_payload


@app.post("/api/audit/a2a")
def run_a2a_audit(request: A2AAuditRequest) -> Dict:
    """Run a standalone security assessment via the SecAgents A2A v1.0 protocol."""
    has_code = bool(request.code and request.code.strip())
    has_repo = bool(request.repo_url and request.repo_url.strip())
    if not (has_code or has_repo or request.demo_mode):
        raise HTTPException(
            status_code=400,
            detail="Provide non-empty 'code', 'repo_url', or set 'demo_mode': true.",
        )

    if not is_secagents_configured():
        raise HTTPException(
            status_code=503,
            detail=(
                "SecAgents A2A is not configured. Set SECAGENTS_API_KEY in your environment "
                "or deployment secrets to enable /api/audit/a2a."
            ),
        )

    try:
        a2a_res = send_a2a_assessment(
            code=request.code or "",
            repo_url=request.repo_url or "",
            filename=request.filename,
            demo_mode=request.demo_mode,
            timeout=180.0,
            max_attempts=2,
            retry_base_delay=5.0,
        )
    except SecAgentsA2AError as exc:
        status_code = 401 if exc.status_code == 401 else 502
        raise HTTPException(status_code=status_code, detail=str(exc)) from exc

    summary = a2a_res.get("summary", {})
    findings = a2a_findings_to_audit_dicts(summary, a2a_res.get("structured_data"))
    return {
        "protocol": a2a_res.get("protocol", "a2a-1.0"),
        "agent": a2a_res.get("agent", {}),
        "task_id": a2a_res.get("task_id", ""),
        "state": a2a_res.get("state", "TASK_STATE_COMPLETED"),
        "summary": summary,
        "findings": findings,
        "report": a2a_res.get("markdown", ""),
        "structured_data": a2a_res.get("structured_data"),
    }


@app.get("/api/artifacts")
def list_artifacts() -> List[Dict]:
    """List simulated CI/CD build artifacts."""
    return [artifact.to_dict() for artifact in get_build_artifacts()]


@app.get("/api/artifacts/{build_number}/{file_name}")
def download_artifact(build_number: int, file_name: str) -> Response:
    """Download a specific simulated build artifact."""
    for artifact in get_build_artifacts():
        if artifact.build_number == build_number and artifact.file_name == file_name:
            data = get_artifact_data(artifact)
            return Response(
                content=data,
                media_type="application/octet-stream",
                headers={
                    "Content-Disposition": f'attachment; filename="{artifact.file_name}"'
                },
            )
    raise HTTPException(status_code=404, detail="Build artifact not found.")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app:app",
        host="0.0.0.0",
        port=int(os.getenv("PORT", "8000")),
        reload=True,
    )
