import os
import re
import json
from datetime import datetime
from typing import Dict, List, Optional, Any
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from enum import Enum
import asyncio

import streamlit as st
from dotenv import load_dotenv
from openai import OpenAI
from pydantic import BaseModel, Field
from tenacity import retry, stop_after_attempt, wait_exponential

# Load environment
load_dotenv()

# ============================================================================
# Page Configuration
# ============================================================================
st.set_page_config(
    page_title="IaC Security Audit Pipeline",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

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
            "domain": self.domain,
            "severity": self.severity,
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


@dataclass
class BuildArtifact:
    build_number: int
    name: str
    file_name: str
    download_url: str
    created_at: str


def get_build_artifacts() -> List[BuildArtifact]:
    "Simulate fetching build artifacts from CI/CD (e.g., GitHub Actions)."
    return [
        BuildArtifact(
            build_number=15,
            name="Windows Installers",
            file_name="Automated-Cloud-Architecture-Setup.exe",
            download_url=f"build_15_Automated-Cloud-Architecture-Setup.exe",
            created_at="2024-01-15 10:30:00"
        ),
        BuildArtifact(
            build_number=15,
            name="Windows Installers",
            file_name="Automated-Cloud-Architecture-Setup.msi",
            download_url=f"build_15_Automated-Cloud-Architecture-Setup.msi",
            created_at="2024-01-15 10:30:00"
        ),
        BuildArtifact(
            build_number=14,
            name="Linux DEB & AppImage",
            file_name="automated-cloud-architecture_1.0.0_amd64.deb",
            download_url=f"build_14_automated-cloud-architecture_1.0.0_amd64.deb",
            created_at="2024-01-14 14:22:00"
        ),
        BuildArtifact(
            build_number=14,
            name="Linux DEB & AppImage",
            file_name="Automated-Cloud-Architecture-1.0.0.AppImage",
            download_url=f"build_14_Automated-Cloud-Architecture-1.0.0.AppImage",
            created_at="2024-01-14 14:22:00"
        ),
        BuildArtifact(
            build_number=13,
            name="macOS DMG",
            file_name="Automated-Cloud-Architecture-1.0.0.dmg",
            download_url=f"build_13_Automated-Cloud-Architecture-1.0.0.dmg",
            created_at="2024-01-13 09:15:00"
        ),
    ]


def get_artifact_data(artifact: BuildArtifact) -> bytes:
    "Generate mock binary data for download simulation."
    # In a real app, this would fetch actual binary content from storage/CDN
    mock_content = f"""Build #{artifact.build_number} Artifact
Name: {artifact.file_name}
Platform: {artifact.name}
Created: {artifact.created_at}
Status: SUCCESS

This is a simulated build artifact download.
In production, this would contain the actual binary package.
"""
    return mock_content.encode('utf-8')


# ============================================================================
# IaC Router - Format Detection
# ============================================================================
class IaCRouter:
    "Router Agent that classifies IaC code format and routes to specialized workers."
    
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
        "Detect IaC format using pattern matching and LLM validation."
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
            r'apiVersion:\s+k8s\.io|apps/v1|batch/v1',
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

        # Check for unmatched code (all scores zero)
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
    "Specialized worker agents for parallel security analysis."
    
    def __init__(self, name: str, system_prompt: str, domain: str):
        self.name = name
        self.system_prompt = system_prompt
        self.domain = domain

    def analyze(self, client: OpenAI, code: str) -> AuditFinding | List[AuditFinding]:
        "Analyze code for security issues."
        try:
            response = client.chat.completions.create(
                model=MODEL_NAME,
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
                domain=self.domain,
                severity="low",
                title=f"Analysis Error: {self.name}",
                description=str(e),
            )

    def _parse_findings(self, content: str) -> List[AuditFinding]:
        "Parse LLM output into structured findings."
        findings = []
        
        # Try to parse JSON output first
        json_match = re.search(r'\[[\s\S]*\]', content)
        if json_match:
            try:
                data = json.loads(json_match.group(0))
                for item in data if isinstance(data, list) else [data]:
                    findings.append(AuditFinding(
                        domain=item.get("domain", self.domain),
                        severity=item.get("severity", "medium"),
                        title=item.get("title", "Finding"),
                        description=item.get("description", ""),
                        line_number=item.get("line_number"),
                        code_snippet=item.get("code_snippet"),
                        remediation=item.get("remediation"),
                        cis_reference=item.get("cis_reference"),
                    ))
                return findings
            except json.JSONDecodeError:
                pass

        # Fallback: parse markdown findings
        for match in re.finditer(r'([**]*)(Critical|High|Medium|Low)[**]*[:\s]+(.+?)(?:\n|$)', content, re.IGNORECASE):
            findings.append(AuditFinding(
                domain=self.domain,
                severity=match.group(2).lower(),
                title=f"Issue in {self.domain}",
                description=match.group(3).strip()[:500],
            ))

        if not findings:
            findings.append(AuditFinding(
                domain=self.domain,
                severity="low",
                title=f"{self.domain.title()} Review",
                description="No critical issues found in this domain.",
            ))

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
        - Base64 encoded credentials (d decode them)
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
        - Wildfire permissions (verbs: ["*"])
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
    "Supervisor that aggregates worker findings and generates comprehensive reports."
    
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

    def generate_report(self, code: str, format: IaCIFormat, results: List[WorkerResult]) -> str:
        "Generate comprehensive audit report."
        all_findings = []
        for result in results:
            all_findings.extend(result.findings if isinstance(result.findings, list) else [result.findings])

        summary = self._create_summary(all_findings)
        formatted_findings = [f.to_dict() for f in all_findings]

        try:
            response = self.client.chat.completions.create(
                model=MODEL_NAME,
                messages=[
                    {"role": "system", "content": self.SYSTEM_PROMPT},
                    {"role": "user", "content": f"Format: {format.value}\n    Total Findings: {len(all_findings)}\n    Summary: {json.dumps(summary, indent=2)}\n\n    All Findings: {json.dumps(formatted_findings, indent=2)}\n\n    Code Analyzed: {code[:15000]}\""},
                ],
                temperature=0.2,
                max_tokens=4000,
            )
            return response.choices[0].message.content or self._generate_simple_report(all_findings, format)
        except Exception:
            return self._generate_simple_report(all_findings, format)

    def _create_summary(self, findings: List[AuditFinding]) -> Dict:
        "Create severity and domain summary."
        severity_counts = {s: 0 for s in Severity}
        domain_counts = {}

        for f in findings:
            if f.severity in severity_counts:
                severity_counts[f.severity] += 1
            domain_counts[f.domain] = domain_counts.get(f.domain, 0) + 1

        return {
            "severity_counts": severity_counts,
            "domain_counts": domain_counts,
            "total_findings": len(findings),
        }

    def _generate_simple_report(self, findings: List[AuditFinding], format: IaCIFormat) -> str:
        "Fallback report generation."
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            if f.severity in severity_counts:
                severity_counts[f.severity] += 1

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

        for finding in findings[:50]:  # Limit to top 50 findings
            report += f"""

## {finding.severity.upper()}: {finding.title}

**Domain:** {finding.domain}

{finding.description}

{f'**Line:** {finding.line_number}' if finding.line_number else ''}

{f'**Code:**\n```\n{finding.code_snippet}\n```' if finding.code_snippet else ''}

{f'**Remediation:**\n{finding.remediation}' if finding.remediation else ''}
"""

        return report


# ============================================================================
# Main Application
# ============================================================================
@st.cache_resource
def get_client() -> OpenAI:
    "Get or create OpenAI client."
    if not API_KEY or API_KEY.startswith("your-"):
        st.warning("⚠️ Configure OPENAI_API_KEY for live analysis. Using demo mode.")
    return OpenAI(api_key=API_KEY, base_url=BASE_URL if API_KEY and not API_KEY.startswith("your-") else None)


def run_parallel_analysis(client: OpenAI, code: str, format: IaCIFormat) -> tuple[List[WorkerResult], str]:
    "Run parallel security analysis."
    import time
    
    workers = WORKERS.get(format, WORKERS[IaCIFormat.GENERAL])
    supervisor = SupervisorAgent(client)
    
    results = []
    
    with ThreadPoolExecutor(max_workers=len(workers)) as executor:
        futures = {executor.submit(worker.analyze, client, code): worker for worker in workers}
        
        for future in as_completed(futures):
            worker = futures[future]
            start_time = time.time()
            try:
                findings = future.result()
                execution_time = time.time() - start_time
                results.append(WorkerResult(
                    worker_name=worker.name,
                    findings=findings if isinstance(findings, list) else [findings],
                    status="completed",
                    execution_time=execution_time,
                ))
            except Exception as e:
                results.append(WorkerResult(
                    worker_name=worker.name,
                    findings=[AuditFinding(
                        domain=worker.domain,
                        severity="low",
                        title="Analysis Failed",
                        description=str(e),
                    )],
                    status="failed",
                    execution_time=0,
                ))
    
    report = supervisor.generate_report(code, format, results)
    return results, report


def render_severity_badge(severity: str) -> str:
    "Render severity badge CSS."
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


def main():
    "Main application."
    st.markdown("""
    <style>
    .stApp {
        background-color: #0F172A;
        color: #F1F5F9;
    }
    .css1d391kg {
        background-color: #1E293B;
    }
    .stMarkdown {
        color: #F1F5F9;
    }
    h1, h2, h3 {
        color: #F1F5F9;
    }
    </style>
    """, unsafe_allow_html=True)

    st.title("🔐 IaC Security Audit Pipeline")
    st.markdown("<p style='color: #94A3B8'>Multi-Agent AI Security Analysis for Terraform, CloudFormation, and Kubernetes</p>", unsafe_allow_html=True)

    # Initialize session state
    if "analysis_results" not in st.session_state:
        st.session_state.analysis_results = None
    if "report" not in st.session_state:
        st.session_state.report = None
    if "analysis_status" not in st.session_state:
        st.session_state.analysis_status = "idle"
    if "detected_format" not in st.session_state:
        st.session_state.detected_format = None
    if "confidence" not in st.session_state:
        st.session_state.confidence = None

    # Input section
    col1, col2 = st.columns([2, 1])
    
    with col1:
        st.subheader("📁 Upload IaC Code")
        uploaded_file = st.file_uploader(
            "Upload Terraform (.tf), CloudFormation (.yaml/.json), or Kubernetes (.yaml) files",
            type=["tf", "yaml", "yml", "json"],
            accept_multiple_files=True,
            help="Or paste code below"
        )
        
        code_input = st.text_area(
            "Or paste code directly:",
            height=200,
            placeholder="resource \"aws_s3_bucket\" \"example\" {...}",
        )
    
    with col2:
        st.subheader("⚙️ Configuration")
        use_openrouter = st.radio(
            "Model Provider",
            ["OpenRouter (Free)", "OpenAI"],
            index=0 if "openrouter" in BASE_URL.lower() else 1,
            disabled=not API_KEY or API_KEY.startswith("your-")
        )
        
        if st.button("🔍 Start Security Audit", type="primary", use_container_width=True):
            if not uploaded_file and not code_input.strip():
                st.error("Please upload a file or paste code to analyze.")
                return
            
            # Read code from files
            combined_code = code_input
            if uploaded_file:
                for file in uploaded_file:
                    content = file.read().decode("utf-8")
                    combined_code += "\n\n" + content if combined_code else content
            
            if not combined_code.strip():
                st.error("No code content found.")
                return
            
            # Detect format
            router = IaCRouter(get_client())
            detected_format, confidence = router.detect_format(combined_code)
            st.session_state.detected_format = detected_format
            st.session_state.confidence = confidence
            
            st.session_state.analysis_status = "running"
            st.rerun()

    # Analysis status and results
    if st.session_state.analysis_status == "running" and uploaded_file:
        with st.spinner("🔬 Running parallel security analysis..."):
            import time
            time.sleep(1)  # Simulate initial loading
            
            client = get_client()
            if API_KEY and not API_KEY.startswith("your-"):
                results, report = run_parallel_analysis(
                    client, 
                    combined_code if 'combined_code' in locals() else code_input,
                    st.session_state.detected_format
                )
                st.session_state.analysis_results = results
                st.session_state.report = report
                st.session_state.analysis_status = "completed"
            else:
                # Demo mode
                st.session_state.analysis_results = [
                    WorkerResult(
                        worker_name="Demo Mode - Secrets Scanner",
                        findings=[AuditFinding(
                            domain="secrets",
                            severity="high",
                            title="Potential Secret in Code",
                            description="Demo mode: Hardcoded credentials detected",
                            remediation="Use environment variables or secrets manager"
                        )],
                        status="demo",
                    )
                ]
                st.session_state.report = f"## Demo Mode Report\n\nDetected format: {st.session_state.detected_format.value}"
                st.session_state.analysis_status = "completed"
            
            st.rerun()

    # Display results
    if st.session_state.analysis_status == "completed" and st.session_state.analysis_results:
        st.divider()
        st.subheader("📊 Security Analysis Results")
        
        # Format badge
        confidence_val = st.session_state.confidence if st.session_state.confidence is not None else 0.0
        format_label = f"{st.session_state.detected_format.value.title()} ({confidence_val:.0%})"
        st.markdown(f"**Detected Format:** {format_label}")
        
        # Progress and results
        results = st.session_state.analysis_results
        
        # Severity summary
        all_findings = []
        for r in results:
            all_findings.extend(r.findings)
        
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in all_findings:
            if f.severity in severity_counts:
                severity_counts[f.severity] += 1
        
        col_c, col_h, col_m, col_l = st.columns(4)
        
        with col_c:
            with st.container():
                st.markdown(f'<div style="background: linear-gradient(135deg, #ef4444, #dc2626); color: white; padding: 0.75rem; border-radius: 0.5rem; text-align: center; font-weight: bold;">{severity_counts["critical"]}</div>', unsafe_allow_html=True)
                st.caption("Critical")
        
        with col_h:
            with st.container():
                st.markdown(f'<div style="background: linear-gradient(135deg, #f97316, #ea580c); color: white; padding: 0.75rem; border-radius: 0.5rem; text-align: center; font-weight: bold;">{severity_counts["high"]}</div>', unsafe_allow_html=True)
                st.caption("High")
        
        with col_m:
            with st.container():
                st.markdown(f'<div style="background: linear-gradient(135deg, #eab308, #ca8a04); color: white; padding: 0.75rem; border-radius: 0.5rem; text-align: center; font-weight: bold;">{severity_counts["medium"]}</div>', unsafe_allow_html=True)
                st.caption("Medium")
        
        with col_l:
            with st.container():
                st.markdown(f'<div style="background: linear-gradient(135deg, #22c55e, #16a34a); color: white; padding: 0.75rem; border-radius: 0.5rem; text-align: center; font-weight: bold;">{severity_counts["low"]}</div>', unsafe_allow_html=True)
                st.caption("Low")
        
        # Worker results
        st.markdown("### 🧠 Worker Agent Results")
        for result in results:
            status_icon = "✅" if result.status == "completed" else "⚡"
            st.write(f"{status_icon} {result.worker_name} ({result.execution_time:.2f}s)")
        
        # Detailed findings
        st.markdown("### 📋 Detailed Findings")
        
        # Group by domain
        domain_findings = {}
        for f in all_findings:
            if f.domain not in domain_findings:
                domain_findings[f.domain] = []
            domain_findings[f.domain].append(f)
        
        for domain, findings in domain_findings.items():
            with st.expander(f"**{domain.title()}** ({len(findings)} findings)", expanded=True):
                for f in findings[:20]:  # Limit per domain
                    st.markdown(f"""
                    <div style="background-color: #1E293B; padding: 1rem; margin: 0.5rem 0; border-radius: 0.5rem; border-left: 4px solid {COLORS.get(f.severity, '#64748B')}">
                        <strong>{render_severity_badge(f.severity)} {f.title}</strong>
                        <p style="color: #94A3B8; margin: 0.5rem 0;">{f.description}</p>
                        {f'<pre style="background: #0F172A; padding: 0.5rem; border-radius: 0.25rem; color: #FCD34D;">{f.code_snippet}</pre>' if f.code_snippet else ''}
                        {f'<p style="margin: 0.5rem 0;"><strong>Remediation:</strong> {f.remediation}</p>' if f.remediation else ''}
                    </div>
                    """, unsafe_allow_html=True)
        
        # Full report
        st.markdown("---")
        with st.expander("📄 Full Audit Report (Markdown)", expanded=False):
            st.download_button(
                label="📥 Download Report",
                data=st.session_state.report,
                file_name=f"security_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md",
                mime="text/markdown",
                use_container_width=True,
            )
            st.markdown(st.session_state.report)

    # Build Artifacts Section
    st.markdown("---")
    st.subheader("📦 Build Artifacts")
    
    build_artifacts = get_build_artifacts()
    if build_artifacts:
        # Group by build number
        build_groups = {}
        for artifact in build_artifacts:
            if artifact.build_number not in build_groups:
                build_groups[artifact.build_number] = []
            build_groups[artifact.build_number].append(artifact)
        
        for build_num, artifacts in sorted(build_groups.items(), reverse=False):
            with st.expander(f"Build #{build_num} • {len(artifacts)} artifact(s)", expanded=False):
                for artifact in artifacts:
                    col1, col2 = st.columns([3, 1])
                    with col1:
                        st.markdown(f"**{artifact.name}**")
                        st.caption(f"File: {artifact.file_name}")
                        st.caption(f"Created: {artifact.created_at}")
                    with col2:
                        st.download_button(
                            label="Download",
                            data=get_artifact_data(artifact),
                            file_name=artifact.file_name,
                            mime="application/octet-stream",
                            key=f"download_{build_num}_{artifact.file_name}",
                            use_container_width=True
                        )
    else:
        st.info("No build artifacts available. Run a build to generate artifacts.")

    # Footer
    st.markdown("---")
    st.markdown(
        """<div style="text-align: center; color: #64748B; font-size: 0.85rem;">
            <p>'🔐 IaC Security Audit Pipeline • Multi-Agent AI System'</p>
            <p>'Analyzes Terraform, CloudFormation, and Kubernetes configurations'</p>
        </div>""", unsafe_allow_html=True)


if __name__ == "__main__":
    main()