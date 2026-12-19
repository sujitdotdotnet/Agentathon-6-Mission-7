"""Self-contained HTML/CSS/JS frontend for the IaC Security Audit Pipeline."""

INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>IaC Security Audit Pipeline</title>
  <style>
    :root {
      --bg: #0F172A;
      --surface: #1E293B;
      --surface-elevated: #273549;
      --border: #334155;
      --primary: #3B82F6;
      --primary-hover: #2563EB;
      --secondary: #64748B;
      --success: #22C55E;
      --warning: #F59E0B;
      --high: #F97316;
      --critical: #EF4444;
      --text-primary: #F1F5F9;
      --text-secondary: #94A3B8;
      --code-bg: #0B1120;
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background-color: var(--bg);
      color: var(--text-primary);
      line-height: 1.6;
    }

    .container {
      max-width: 1200px;
      margin: 0 auto;
      padding: 2rem 1.5rem 3rem;
    }

    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 1rem;
      margin-bottom: 1.75rem;
    }

    h1 {
      margin: 0;
      font-size: 2rem;
      font-weight: 700;
      color: var(--text-primary);
    }

    h2, h3 {
      margin: 0 0 0.75rem;
      color: var(--text-primary);
    }

    .subtitle {
      margin: 0.35rem 0 0;
      color: var(--text-secondary);
      font-size: 1rem;
    }

    .mode-pill {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.4rem 0.85rem;
      border-radius: 9999px;
      font-size: 0.85rem;
      font-weight: 600;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text-primary);
    }

    .mode-dot {
      width: 0.55rem;
      height: 0.55rem;
      border-radius: 9999px;
      background: var(--warning);
    }

    .mode-pill.live .mode-dot {
      background: var(--success);
    }

    .grid {
      display: grid;
      grid-template-columns: 2fr 1fr;
      gap: 1.5rem;
      align-items: start;
    }

    @media (max-width: 860px) {
      .grid {
        grid-template-columns: 1fr;
      }
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 0.75rem;
      padding: 1.25rem;
    }

    .dropzone {
      border: 2px dashed var(--border);
      border-radius: 0.6rem;
      padding: 1.1rem;
      text-align: center;
      background: rgba(15, 23, 42, 0.45);
      cursor: pointer;
      transition: border-color 0.2s, background-color 0.2s;
      margin-bottom: 0.75rem;
    }

    .dropzone.dragover {
      border-color: var(--primary);
      background: rgba(59, 130, 246, 0.1);
    }

    .dropzone p {
      margin: 0.25rem 0;
      color: var(--text-secondary);
      font-size: 0.9rem;
    }

    .dropzone strong {
      color: var(--text-primary);
    }

    .file-chips {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-bottom: 0.75rem;
    }

    .chip {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      padding: 0.25rem 0.6rem;
      border-radius: 9999px;
      background: var(--surface-elevated);
      border: 1px solid var(--border);
      font-size: 0.8rem;
      color: var(--text-primary);
    }

    .chip button {
      background: none;
      border: none;
      color: var(--text-secondary);
      cursor: pointer;
      padding: 0;
      font-size: 0.95rem;
      line-height: 1;
    }

    .chip button:hover {
      color: var(--critical);
    }

    .sample-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
      margin-bottom: 0.65rem;
    }

    .sample-bar span {
      font-size: 0.82rem;
      color: var(--text-secondary);
    }

    .btn-ghost {
      background: var(--surface-elevated);
      color: var(--text-primary);
      border: 1px solid var(--border);
      border-radius: 0.45rem;
      padding: 0.3rem 0.65rem;
      font-size: 0.8rem;
      cursor: pointer;
      transition: border-color 0.15s, background-color 0.15s;
    }

    .btn-ghost:hover {
      border-color: var(--primary);
      background: rgba(59, 130, 246, 0.15);
    }

    label.field-label {
      display: block;
      font-size: 0.9rem;
      color: var(--text-secondary);
      margin-bottom: 0.4rem;
    }

    textarea {
      width: 100%;
      min-height: 230px;
      background: var(--code-bg);
      color: var(--text-primary);
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.85rem;
      font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.875rem;
      resize: vertical;
    }

    textarea:focus {
      outline: 2px solid var(--primary);
      border-color: var(--primary);
    }

    .radio-group {
      display: flex;
      flex-direction: column;
      gap: 0.5rem;
      margin: 0.5rem 0 1rem;
    }

    .radio-option {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.55rem 0.75rem;
      border-radius: 0.5rem;
      background: rgba(15, 23, 42, 0.5);
      border: 1px solid var(--border);
      cursor: pointer;
      font-size: 0.9rem;
    }

    .radio-option.disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }

    .hint-box {
      background: rgba(245, 158, 11, 0.12);
      border: 1px solid rgba(245, 158, 11, 0.4);
      color: #FDE68A;
      border-radius: 0.5rem;
      padding: 0.65rem 0.8rem;
      font-size: 0.84rem;
      margin-bottom: 1rem;
    }

    .btn-primary {
      width: 100%;
      background: var(--primary);
      color: #FFFFFF;
      border: none;
      border-radius: 0.5rem;
      padding: 0.75rem 1rem;
      font-size: 0.95rem;
      font-weight: 600;
      cursor: pointer;
      transition: background-color 0.15s;
    }

    .btn-primary:hover:not(:disabled) {
      background: var(--primary-hover);
    }

    .btn-primary:disabled {
      opacity: 0.65;
      cursor: wait;
    }

    .error-banner {
      margin-top: 0.75rem;
      background: rgba(239, 68, 68, 0.15);
      border: 1px solid rgba(239, 68, 68, 0.5);
      color: #FECACA;
      border-radius: 0.5rem;
      padding: 0.65rem 0.85rem;
      font-size: 0.88rem;
      display: none;
    }

    hr.divider {
      border: 0;
      border-top: 1px solid var(--border);
      margin: 2rem 0;
    }

    .results-section {
      display: none;
    }

    .results-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      margin-bottom: 1rem;
    }

    .meta-badges {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: center;
    }

    .format-badge {
      background: rgba(59, 130, 246, 0.18);
      border: 1px solid rgba(59, 130, 246, 0.45);
      color: #BFDBFE;
      padding: 0.3rem 0.75rem;
      border-radius: 9999px;
      font-size: 0.85rem;
      font-weight: 600;
    }

    .severity-grid {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 1rem;
      margin: 1rem 0 1.5rem;
    }

    @media (max-width: 640px) {
      .severity-grid {
        grid-template-columns: repeat(2, 1fr);
      }
    }

    .sev-card-wrap {
      text-align: center;
    }

    .sev-card {
      color: #FFFFFF;
      padding: 0.85rem;
      border-radius: 0.55rem;
      font-size: 1.5rem;
      font-weight: 700;
    }

    .sev-critical { background: linear-gradient(135deg, #ef4444, #dc2626); }
    .sev-high { background: linear-gradient(135deg, #f97316, #ea580c); }
    .sev-medium { background: linear-gradient(135deg, #eab308, #ca8a04); }
    .sev-low { background: linear-gradient(135deg, #22c55e, #16a34a); }

    .sev-caption {
      margin-top: 0.35rem;
      font-size: 0.82rem;
      color: var(--text-secondary);
    }

    .worker-list {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(240px, 1fr));
      gap: 0.6rem;
      margin-bottom: 1.5rem;
    }

    .worker-item {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      padding: 0.6rem 0.85rem;
      font-size: 0.9rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.5rem;
    }

    details.expander {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 0.65rem;
      margin-bottom: 0.85rem;
      overflow: hidden;
    }

    details.expander summary {
      padding: 0.85rem 1rem;
      cursor: pointer;
      font-weight: 600;
      list-style: none;
      display: flex;
      justify-content: space-between;
      align-items: center;
      background: rgba(30, 41, 59, 0.9);
    }

    details.expander summary::-webkit-details-marker {
      display: none;
    }

    details.expander summary::after {
      content: "▾";
      color: var(--text-secondary);
      font-size: 0.95rem;
    }

    details.expander[open] summary::after {
      content: "▴";
    }

    .expander-body {
      padding: 0.75rem 1rem 1rem;
      border-top: 1px solid var(--border);
    }

    .finding-card {
      background: var(--bg);
      padding: 1rem;
      margin: 0.6rem 0;
      border-radius: 0.5rem;
      border-left: 4px solid var(--secondary);
    }

    .finding-title-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
    }

    .badge {
      color: #FFFFFF;
      padding: 0.2rem 0.65rem;
      border-radius: 9999px;
      font-size: 0.75rem;
      font-weight: 600;
      letter-spacing: 0.02em;
    }

    .finding-desc {
      color: var(--text-secondary);
      margin: 0.5rem 0;
      font-size: 0.92rem;
    }

    .finding-meta {
      font-size: 0.82rem;
      color: var(--text-secondary);
      margin: 0.35rem 0;
    }

    pre.code-block {
      background: #020617;
      border: 1px solid var(--border);
      padding: 0.65rem;
      border-radius: 0.35rem;
      color: #FCD34D;
      overflow-x: auto;
      font-size: 0.83rem;
      margin: 0.5rem 0;
    }

    .report-actions {
      display: flex;
      flex-wrap: wrap;
      gap: 0.65rem;
      margin-bottom: 0.85rem;
    }

    .btn-secondary {
      background: var(--surface-elevated);
      color: var(--text-primary);
      border: 1px solid var(--border);
      border-radius: 0.45rem;
      padding: 0.5rem 0.9rem;
      font-size: 0.88rem;
      font-weight: 500;
      cursor: pointer;
    }

    .btn-secondary:hover {
      border-color: var(--primary);
    }

    pre.report-markdown {
      background: var(--code-bg);
      border: 1px solid var(--border);
      padding: 1rem;
      border-radius: 0.5rem;
      white-space: pre-wrap;
      word-break: break-word;
      font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.84rem;
      color: var(--text-primary);
      max-height: 460px;
      overflow-y: auto;
    }

    .artifact-row {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 0.75rem;
      padding: 0.65rem 0;
      border-bottom: 1px solid var(--border);
    }

    .artifact-row:last-child {
      border-bottom: none;
    }

    .artifact-meta {
      font-size: 0.82rem;
      color: var(--text-secondary);
    }

    .download-link {
      display: inline-block;
      text-decoration: none;
      background: var(--primary);
      color: #FFFFFF;
      padding: 0.45rem 0.9rem;
      border-radius: 0.45rem;
      font-size: 0.85rem;
      font-weight: 600;
    }

    .download-link:hover {
      background: var(--primary-hover);
    }

    footer {
      text-align: center;
      color: var(--secondary);
      font-size: 0.85rem;
      margin-top: 1.5rem;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>🔐 IaC Security Audit Pipeline</h1>
        <p class="subtitle">Multi-Agent AI Security Analysis for Terraform, CloudFormation, and Kubernetes</p>
      </div>
      <div id="modePill" class="mode-pill" aria-live="polite">
        <span class="mode-dot"></span>
        <span id="modeText">Checking status...</span>
      </div>
    </header>

    <div class="grid">
      <section class="card">
        <h2>📁 Upload IaC Code</h2>
        <div id="dropzone" class="dropzone" tabindex="0" role="button" aria-label="Upload Terraform, CloudFormation, or Kubernetes files">
          <strong>Drop `.tf`, `.yaml`, `.yml`, or `.json` files here</strong>
          <p>or click to browse multiple files (merged with code below)</p>
          <input id="fileInput" type="file" accept=".tf,.yaml,.yml,.json" multiple hidden />
        </div>
        <div id="fileChips" class="file-chips"></div>

        <div class="sample-bar">
          <span>Quick samples:</span>
          <button type="button" class="btn-ghost" data-sample="terraform">Terraform</button>
          <button type="button" class="btn-ghost" data-sample="cloudformation">CloudFormation</button>
          <button type="button" class="btn-ghost" data-sample="kubernetes">Kubernetes</button>
          <button type="button" class="btn-ghost" id="clearBtn">Clear</button>
        </div>

        <label class="field-label" for="codeInput">Or paste code directly:</label>
        <textarea id="codeInput" placeholder='resource "aws_s3_bucket" "example" {&#10;  bucket = "my-bucket"&#10;}'></textarea>
      </section>

      <aside class="card">
        <h2>⚙️ Configuration</h2>
        <label class="field-label">Model Provider</label>
        <div class="radio-group" id="providerGroup">
          <label class="radio-option">
            <input type="radio" name="provider" value="openrouter" checked />
            <span>OpenRouter (Free)</span>
          </label>
          <label class="radio-option">
            <input type="radio" name="provider" value="openai" />
            <span>OpenAI</span>
          </label>
        </div>

        <div id="demoHint" class="hint-box" style="display: none;">
          ⚠️ <code>OPENAI_API_KEY</code> is not configured on the server. Running in deterministic <strong>Demo Mode</strong>.
        </div>

        <label class="radio-option" style="margin-top: 0.75rem;">
          <input type="checkbox" id="includeSecAgents" />
          <span>Include SecAgents A2A Deep Scan</span>
        </label>
        <div id="a2aHint" class="hint-box" style="display: none; margin-top: 0.5rem;"></div>

        <button id="auditBtn" type="button" class="btn-primary">🔍 Start Security Audit</button>
        <div id="errorBanner" class="error-banner" role="alert"></div>
      </aside>
    </div>

    <section id="resultsSection" class="results-section">
      <hr class="divider" />
      <div class="results-header">
        <h2>📊 Security Analysis Results</h2>
        <div class="meta-badges">
          <span id="formatBadge" class="format-badge"></span>
          <span id="resultModeBadge" class="format-badge"></span>
        </div>
      </div>

      <div class="severity-grid">
        <div class="sev-card-wrap">
          <div id="countCritical" class="sev-card sev-critical">0</div>
          <div class="sev-caption">Critical</div>
        </div>
        <div class="sev-card-wrap">
          <div id="countHigh" class="sev-card sev-high">0</div>
          <div class="sev-caption">High</div>
        </div>
        <div class="sev-card-wrap">
          <div id="countMedium" class="sev-card sev-medium">0</div>
          <div class="sev-caption">Medium</div>
        </div>
        <div class="sev-card-wrap">
          <div id="countLow" class="sev-card sev-low">0</div>
          <div class="sev-caption">Low</div>
        </div>
      </div>

      <h3>🧠 Worker Agent Results</h3>
      <div id="workerList" class="worker-list"></div>

      <h3>📋 Detailed Findings</h3>
      <div id="findingsContainer"></div>

      <details class="expander" id="reportExpander">
        <summary>📄 Full Audit Report (Markdown)</summary>
        <div class="expander-body">
          <div class="report-actions">
            <button type="button" id="downloadReportBtn" class="btn-primary" style="width: auto;">📥 Download Report</button>
            <button type="button" id="copyReportBtn" class="btn-secondary">📋 Copy Markdown</button>
          </div>
          <pre id="reportMarkdown" class="report-markdown"></pre>
        </div>
      </details>
    </section>

    <hr class="divider" />
    <section>
      <h2>📦 Build Artifacts</h2>
      <div id="artifactsContainer">
        <p class="subtitle">Loading build artifacts...</p>
      </div>
    </section>

    <hr class="divider" />
    <footer>
      <p>🔐 IaC Security Audit Pipeline • Multi-Agent AI System</p>
      <p>Analyzes Terraform, CloudFormation, and Kubernetes configurations</p>
    </footer>
  </div>

  <script>
    const SEVERITY_COLORS = {
      critical: "#EF4444",
      high: "#F97316",
      medium: "#F59E0B",
      low: "#3B82F6",
    };

    const SAMPLES = {
      terraform: `provider "aws" {
  region     = "us-east-1"
  access_key = "AKIAIOSFODNN7EXAMPLE"
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

resource "aws_s3_bucket" "data" {
  bucket = "company-public-data"
}

resource "aws_security_group" "ssh_open" {
  name = "allow_all_ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "admin" {
  name = "wildcard_admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action   = "*"
      Effect   = "Allow"
      Resource = "*"
    }]
  })
}`,
      cloudformation: `AWSTemplateFormatVersion: '2010-09-09'
Description: Sample insecure CloudFormation template
Parameters:
  DBPassword:
    Type: String
    Default: "SuperSecretPassword123"
Resources:
  WebSecurityGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: Open SSH
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0`,
      kubernetes: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: insecure-app
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: web
          image: nginx:latest
          securityContext:
            privileged: true
          env:
            - name: API_TOKEN
              value: "hardcoded-token-12345"`
    };

    const uploadedFiles = [];
    let latestReport = "";

    function escapeHtml(value) {
      if (value === null || value === undefined) return "";
      return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    function renderFileChips() {
      const container = document.getElementById("fileChips");
      container.innerHTML = uploadedFiles.map((f, idx) => `
        <span class="chip">
          <span>${escapeHtml(f.name)}</span>
          <button type="button" aria-label="Remove ${escapeHtml(f.name)}" data-remove-idx="${idx}">×</button>
        </span>
      `).join("");

      container.querySelectorAll("button[data-remove-idx]").forEach((btn) => {
        btn.addEventListener("click", () => {
          uploadedFiles.splice(Number(btn.dataset.removeIdx), 1);
          renderFileChips();
        });
      });
    }

    async function handleFiles(fileList) {
      for (const file of fileList) {
        const text = await file.text();
        uploadedFiles.push({ name: file.name, content: text });
      }
      renderFileChips();
    }

    const dropzone = document.getElementById("dropzone");
    const fileInput = document.getElementById("fileInput");

    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        fileInput.click();
      }
    });
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", async (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      if (e.dataTransfer?.files?.length) {
        await handleFiles(e.dataTransfer.files);
      }
    });
    fileInput.addEventListener("change", async (e) => {
      if (e.target.files?.length) {
        await handleFiles(e.target.files);
        e.target.value = "";
      }
    });

    document.querySelectorAll("button[data-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("codeInput").value = SAMPLES[btn.dataset.sample] || "";
      });
    });

    document.getElementById("clearBtn").addEventListener("click", () => {
      document.getElementById("codeInput").value = "";
      uploadedFiles.length = 0;
      renderFileChips();
    });

    async function loadHealth() {
      try {
        const res = await fetch("/api/health");
        const data = await res.json();
        const pill = document.getElementById("modePill");
        const text = document.getElementById("modeText");
        const demoHint = document.getElementById("demoHint");
        const radios = document.querySelectorAll('input[name="provider"]');

        if (data.mode === "live") {
          pill.classList.add("live");
          text.textContent = "Live AI Mode";
          demoHint.style.display = "none";
        } else {
          pill.classList.remove("live");
          text.textContent = "Demo Mode";
          demoHint.style.display = "block";
        }

        radios.forEach((r) => {
          if (r.value === data.default_provider) {
            r.checked = true;
          }
          r.disabled = data.mode !== "live";
          r.closest(".radio-option").classList.toggle("disabled", data.mode !== "live");
        });

        const a2aHint = document.getElementById("a2aHint");
        const a2aCheckbox = document.getElementById("includeSecAgents");
        if (a2aHint && a2aCheckbox) {
          a2aHint.style.display = "block";
          if (data.secagents_a2a_configured) {
            a2aHint.innerHTML = "✅ <code>SECAGENTS_API_KEY</code> detected — A2A v1.0 deep scan is ready.";
            a2aCheckbox.disabled = false;
          } else {
            a2aHint.innerHTML = "ℹ️ Set <code>SECAGENTS_API_KEY</code> on the server to enable SecAgents A2A v1.0 deep scans.";
            a2aCheckbox.disabled = false;
          }
        }
      } catch (err) {
        document.getElementById("modeText").textContent = "Status unavailable";
      }
    }

    async function loadArtifacts() {
      const container = document.getElementById("artifactsContainer");
      try {
        const res = await fetch("/api/artifacts");
        const artifacts = await res.json();
        if (!artifacts.length) {
          container.innerHTML = `<p class="subtitle">No build artifacts available. Run a build to generate artifacts.</p>`;
          return;
        }

        const groups = {};
        for (const artifact of artifacts) {
          if (!groups[artifact.build_number]) groups[artifact.build_number] = [];
          groups[artifact.build_number].push(artifact);
        }

        const buildNumbers = Object.keys(groups).map(Number).sort((a, b) => a - b);
        container.innerHTML = buildNumbers.map((buildNum) => {
          const items = groups[buildNum];
          const rows = items.map((a) => `
            <div class="artifact-row">
              <div>
                <strong>${escapeHtml(a.name)}</strong>
                <div class="artifact-meta">File: ${escapeHtml(a.file_name)}</div>
                <div class="artifact-meta">Created: ${escapeHtml(a.created_at)}</div>
              </div>
              <a class="download-link" href="/api/artifacts/${encodeURIComponent(buildNum)}/${encodeURIComponent(a.file_name)}">Download</a>
            </div>
          `).join("");

          return `
            <details class="expander">
              <summary>Build #${buildNum} • ${items.length} artifact(s)</summary>
              <div class="expander-body">${rows}</div>
            </details>
          `;
        }).join("");
      } catch (err) {
        container.innerHTML = `<p class="subtitle">Failed to load build artifacts.</p>`;
      }
    }

    function renderResults(data) {
      const section = document.getElementById("resultsSection");
      section.style.display = "block";

      const pct = Math.round((data.confidence || 0) * 100);
      const formatTitle = (data.detected_format || "general").replace(/^./, (c) => c.toUpperCase());
      document.getElementById("formatBadge").textContent = `Detected Format: ${formatTitle} (${pct}%)`;
      document.getElementById("resultModeBadge").textContent = data.mode === "live" ? "Live AI Analysis" : "Demo Mode Analysis";

      const counts = data.summary?.severity_counts || {};
      document.getElementById("countCritical").textContent = counts.critical ?? 0;
      document.getElementById("countHigh").textContent = counts.high ?? 0;
      document.getElementById("countMedium").textContent = counts.medium ?? 0;
      document.getElementById("countLow").textContent = counts.low ?? 0;

      const workerList = document.getElementById("workerList");
      workerList.innerHTML = (data.workers || []).map((w) => {
        const icon = w.status === "completed" ? "✅" : (w.status === "failed" ? "❌" : "⚡");
        const timeStr = Number(w.execution_time || 0).toFixed(2);
        return `
          <div class="worker-item">
            <span>${icon} ${escapeHtml(w.worker_name)}</span>
            <span style="color: var(--text-secondary); font-size: 0.82rem;">${timeStr}s</span>
          </div>
        `;
      }).join("");

      const domainGroups = {};
      for (const f of data.findings || []) {
        const domain = f.domain || "misc";
        if (!domainGroups[domain]) domainGroups[domain] = [];
        domainGroups[domain].push(f);
      }

      const findingsContainer = document.getElementById("findingsContainer");
      findingsContainer.innerHTML = Object.entries(domainGroups).map(([domain, items]) => {
        const domainTitle = domain.replace(/^./, (c) => c.toUpperCase());
        const cards = items.slice(0, 20).map((f) => {
          const sev = (f.severity || "low").toLowerCase();
          const color = SEVERITY_COLORS[sev] || "#64748B";
          const lineHtml = f.line_number ? `<div class="finding-meta"><strong>Line:</strong> ${escapeHtml(f.line_number)}</div>` : "";
          const cisHtml = f.cis_reference ? `<div class="finding-meta"><strong>Compliance:</strong> ${escapeHtml(f.cis_reference)}</div>` : "";
          const snippetHtml = f.code_snippet ? `<pre class="code-block">${escapeHtml(f.code_snippet)}</pre>` : "";
          const remHtml = f.remediation ? `<p style="margin: 0.5rem 0 0; font-size: 0.9rem;"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</p>` : "";
          return `
            <div class="finding-card" style="border-left-color: ${color};">
              <div class="finding-title-row">
                <span class="badge" style="background-color: ${color};">${escapeHtml(sev.toUpperCase())}</span>
                <strong>${escapeHtml(f.title)}</strong>
              </div>
              <p class="finding-desc">${escapeHtml(f.description)}</p>
              ${lineHtml}
              ${cisHtml}
              ${snippetHtml}
              ${remHtml}
            </div>
          `;
        }).join("");

        return `
          <details class="expander" open>
            <summary>${escapeHtml(domainTitle)} (${items.length} findings)</summary>
            <div class="expander-body">${cards}</div>
          </details>
        `;
      }).join("");

      latestReport = data.report || "";
      document.getElementById("reportMarkdown").textContent = latestReport;
      section.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    document.getElementById("auditBtn").addEventListener("click", async () => {
      const errorBanner = document.getElementById("errorBanner");
      errorBanner.style.display = "none";

      const pasted = document.getElementById("codeInput").value;
      const parts = [];
      if (pasted.trim()) parts.push(pasted);
      for (const f of uploadedFiles) {
        if (f.content.trim()) parts.push(f.content);
      }
      const combinedCode = parts.join("\\n\\n");

      if (!combinedCode.trim()) {
        errorBanner.textContent = "Please upload a file or paste code to analyze.";
        errorBanner.style.display = "block";
        return;
      }

      const provider = document.querySelector('input[name="provider"]:checked')?.value || "openrouter";
      const includeSecAgents = document.getElementById("includeSecAgents")?.checked || false;
      const btn = document.getElementById("auditBtn");
      btn.disabled = true;
      btn.textContent = includeSecAgents
        ? "🔬 Running IaC + SecAgents A2A analysis..."
        : "🔬 Running parallel security analysis...";

      try {
        const res = await fetch("/api/audit", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            code: combinedCode,
            provider,
            include_secagents: includeSecAgents,
          }),
        });
        const payload = await res.json();
        if (!res.ok) {
          throw new Error(payload.detail || "Audit request failed.");
        }
        renderResults(payload);
      } catch (err) {
        errorBanner.textContent = err.message || "Unexpected error during analysis.";
        errorBanner.style.display = "block";
      } finally {
        btn.disabled = false;
        btn.textContent = "🔍 Start Security Audit";
      }
    });

    document.getElementById("downloadReportBtn").addEventListener("click", () => {
      if (!latestReport) return;
      const blob = new Blob([latestReport], { type: "text/markdown;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
      a.href = url;
      a.download = `security_audit_${stamp}.md`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    });

    document.getElementById("copyReportBtn").addEventListener("click", async () => {
      if (!latestReport) return;
      const btn = document.getElementById("copyReportBtn");
      try {
        await navigator.clipboard.writeText(latestReport);
        btn.textContent = "✅ Copied!";
        setTimeout(() => { btn.textContent = "📋 Copy Markdown"; }, 1800);
      } catch {
        btn.textContent = "Copy failed";
      }
    });

    loadHealth();
    loadArtifacts();
  </script>
</body>
</html>
"""
