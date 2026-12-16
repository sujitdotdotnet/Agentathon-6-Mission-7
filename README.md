# 🔐 IaC Security Audit Pipeline

**Multi-Agent AI System for Automated Cloud Architecture & Infrastructure-as-Code (IaC) Security Auditing**

Analyze Terraform, CloudFormation, and Kubernetes configurations with parallel AI-powered security analysis across 6 specialized domains.

---

## 🎯 Problem Solved

**Comprehensive IaC Security Audit Pipeline**

Instead of manual security reviews taking hours, upload your IaC code and receive:
- Multi-dimensional security assessment (secrets, IAM, network, compliance, encryption, misconfigurations)
- Parallel analysis across 6 specialized AI agents
- Prioritized findings with remediation guidance
- CIS/NIST compliance mapping

---

## ✨ Key Features

- **Multi-Agent Architecture**: Router + 6 Parallel Security Workers + Supervisor
- **Format Detection**: Auto-detects Terraform, CloudFormation, Kubernetes, or General code
- **6 Security Domains**: Secrets, IAM, Network, Compliance, Encryption, Misconfiguration
- **Compliance Mapping**: CIS AWS/Azure/GCP benchmarks, NIST 800-53
- **Export Ready**: Download full Markdown security reports
- **Streamlit Cloud Ready**: One-click deploy with secrets configuration

---

## 🧠 Multi-Agent Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        SUPERVISOR AGENT                             │
│  Senior Security Architect - Aggregates findings, generates report  │
└─────────────────────────────┬─────────────────────────────────────┘
                              │
              ┌───────────────┼───────────────┐
              ▼               ▼               ▼
      ┌───────────────┐ ┌───────────────┐ ┌───────────────┐
      │    ROUTER     │ │ SPECIALISTS     │ │ WORKERS       │
      │ IaC Classifier│ │ (Parallel)      │ │ (6 Domains)   │
      └───────────────┘ └───────────────┘ └───────────────┘
                              │
              ┌───────────────┼───────────────┐
              ▼               ▼               ▼
      ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐
      │ Secrets  │ │   IAM    │ │ Network  │ │ Compliance   │
      │ Scanner  │ │ Analyzer │ │ Security │ │ Mapper (CIS) │
      └──────────┘ └──────────┘ └──────────┘ └──────────────┘
      ┌──────────────┐ ┌──────────────┐
      │  Encryption  │ │ Misconfig    │
      │  Checker     │ │ Detector     │
      └──────────────┘ └──────────────┘
```

### Benefits of This Architecture

| Benefit | How It's Achieved |
|---------|-------------------|
| **Parallel Analysis** | 6 workers run simultaneously via ThreadPoolExecutor |
| **Specialized Prompts** | Each worker has domain-specific system instructions |
| **Faster Results** | ~10s parallel vs ~60s sequential analysis |
| **Comprehensive Coverage** | Multi-dimensional security view |
| **Actionable Reports** | Supervisor aggregates with remediation code |

---

## 🚀 Quick Start

### Local Development

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/iai-security-audit.git
cd iai-security-audit

# 2. Create .env file
cp .env.example .env
# Edit .env and add your OpenRouter API key

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the app
streamlit run app.py
```

### Streamlit Cloud Deployment

```bash
# 1. Push to GitHub
git add .
git commit -m "Initial commit"
git push origin main

# 2. Deploy via Streamlit Cloud
# - Go to https://share.streamlit.io/
# - Connect your GitHub repository
# - Add secrets in Settings → Secrets:
#   OPENAI_API_KEY = "your-openrouter-key"
#   OPENAI_BASE_URL = "https://openrouter.ai/api/v1"
#   MODEL_NAME = "openrouter/free"
```

---

## 📋 Usage

1. **Upload** your IaC file (`.tf`, `.yaml`, `.yml`, `.json`) or paste code
2. **Analyze** - Click "Start Security Audit"
3. **Review** - See findings grouped by security domain
4. **Export** - Download the full Markdown report

---

## 🛠️ Tech Stack

| Component | Technology |
|-----------|------------|
| Frontend | Streamlit 1.40+ |
| Backend | Python 3.10+ |
| LLM API | OpenRouter / OpenAI |
| Models | openrouter/free (default) |
| Concurrency | ThreadPoolExecutor |
| Data Validation | Pydantic |
| Retry Logic | tenacity |

---

## 📁 Project Structure

```
iai-security-audit/
├── app.py                      # Main Streamlit application
├── requirements.txt            # Python dependencies
├── .env.example               # Environment variables template
├── .streamlit/
│   └── secrets.toml.template  # Streamlit Cloud secrets template
├── .gitignore                 # Git ignore rules
├── README.md                  # This file
└── .github/
    └── workflows/
        └── deploy.yml         # Optional CI/CD workflow
```

---

## 🔐 Security Compliance Mapped

| Domain | Frameworks Covered |
|--------|-------------------|
| Secrets Scanner | OWASP, CWE-798, CIS |
| IAM Analyzer | CIS AWS 1.16, NIST 800-53 AC-2 |
| Network Security | CIS AWS 3.x, NIST 800-53 SC-7 |
| Compliance Mapper | CIS AWS/Azure/GCP, NIST, SOC 2 |
| Encryption Checker | CIS 2.x, NIST 800-53 SC-28 |
| Misconfig Detector | CIS, AWS Foundational Best Practices |

---

## 🎨 Design System

- **Background**: Deep obsidian (#0F172A)
- **Surface**: Dark slate (#1E293B)
- **Primary**: Azure blue (#3B82F6)
- **Success**: Emerald (#22C55E)
- **Critical**: Coral (#EF4444)
- **Typography**: Inter (system), JetBrains Mono (code)

---

## 📊 Example Output

```
Severity Summary:
┌─────────────┬───────────┐
│ Critical    │ 2         │
│ High        │ 5         │
│ Medium      │ 8         │
│ Low         │ 3         │
└─────────────┴───────────┘

Workers Completed:
✅ Secrets Scanner (0.8s)
✅ IAM Analyzer (1.2s)
✅ Network Security (0.9s)
✅ Compliance Mapper (1.1s)
✅ Encryption Checker (0.7s)
✅ Misconfig Detector (0.6s)
```

---

## 🚀 Deployment Checklist

- [x] ✅ Code complete
- [x] ✅ Local testing
- [ ] Push to GitHub
- [ ] Configure secrets.toml
- [ ] Deploy to Streamlit Cloud

---

## 📄 License

MIT License

---

## 🙏 Support

For issues and feature requests, please open a GitHub issue.