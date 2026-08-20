<h1 align="center"> 🛡️ Enterprise AI-Powered Phishing & Threat Intelligence Suite 🛡️ </h1>

![SOC Console Banner](https://img.shields.io/badge/SOC%20Console-Enterprise%20Slate%20v3.0-3b82f6?style=for-the-badge)
![Engine](https://img.shields.io/badge/AI%20Engine-100%25%20Offline%20Local%20Reasoning-10b981?style=for-the-badge)
![Security](https://img.shields.io/badge/Security-STIX%202.1%20%2B%20SIEM%20Rules-ef4444?style=for-the-badge)

## ⚙️ About the Project

An enterprise-grade **AI-Powered Threat Intelligence & SOC Triage Console** that detects email phishing attacks, audits domain spoofing & header misalignments, analyzes URL brand typosquatting, extracts IOCs into STIX 2.1 JSON, scans for Quishing (QR Code Phishing), generates automated SIEM rules, and provides **100% offline AI threat reasoning & XAI visual highlights**. Built with **Python**, **Streamlit**, and **scikit-learn** using a sleek enterprise slate design system.

**Zero API keys required — runs 100% locally and privately.**

---

## 🚀 Key Features

- **🤖 Local SOC AI Threat Reasoning Engine**: Performs deep threat triage, identifies attack vectors (BEC, Credential Harvesting, Invoice Scam, Quishing, Inheritance Scam), and recommends containment protocols offline with zero API key dependencies.
- **🔍 Machine Learning Classification**: Multinomial Naive Bayes model trained on labeled email datasets (`CountVectorizer` + NLP preprocessing) with confidence scoring.
- **🛡️ IOC Extractor & STIX 2.1 Generator**: Extracts all Indicators of Compromise (URLs, Domains, IPs, Emails, Urgency Keywords) and exports them as **STIX 2.1 JSON** bundles or CSV blocklists for SIEM/Firewall ingestion.
- **📱 Quishing & Attachment Payload Inspector**: Detects double file extension hazards (`.pdf.exe`), macro-enabled attachments (`.xlsm`, `.iso`), and QR code phishing (Quishing) pretexts.
- **⚙️ Automated SIEM & Gateway Rule Generator**: Automatically generates **YARA rules**, **Sigma log correlation rules**, and **Postfix SEG blocklists** based on analyzed threats.
- **🔗 Deep URL Intelligence & Lookalike Domain Generator**:
  - Brand impersonation & typosquatting detection (Levenshtein distance matching against top brands).
  - Proactive Lookalike Domain Generator (generates homoglyph/subdomain permutations for corporate brand protection).
- **📧 Email Header Inspector & Hop Route Tracer**:
  - Identifies Display Name Spoofing and domain misalignments (`From`, `Reply-To`, `Return-Path`).
  - Audits SPF/DKIM verification status and traces MTA server route hops.
- **👁️ AI Explainability & Visual Threat Highlights (XAI)**:
  - Color-coded text highlights for suspicious tokens, urgency phrases, and malicious links.
- **🧪 Threat Sandbox & Interactive SOC Analyst Quiz**:
  - Pre-loaded attack vector templates (BEC, Microsoft 365, PayPal Fraud, Quishing, Inheritance) for resilience testing.
  - Interactive SOC Analyst Phishing Triage Quiz with instant feedback and scoring.
- **📦 Bulk CSV Scanner & Session Metrics**: Batch process emails with downloadable CSV reports.

---

## 🧑‍💻 Technologies Used

- **Python 3.10+** 🐍
- **Streamlit** 🌐
- **scikit-learn** 🤖
- **pandas & numpy** 📊
- **nltk** 🧠
- **Requests & BeautifulSoup4** 🌍

---

## 🎯 Quick Start & Execution

1. **Setup Virtual Environment & Install Dependencies**
   ```bash
   python -m venv venv
   .\venv\Scripts\activate   # Windows
   source venv/bin/activate  # macOS / Linux

   pip install -r requirements.txt
   ```

2. **Run the SOC Console**
   ```bash
   streamlit run phishing_detection.py
   ```

---

## 🔍 Console Navigation Tabs

| Tab | Description |
|---|---|
| 🔍 **THREAT SCAN & XAI** | Single email analysis → Local AI Verdict + Threat Radar + XAI Highlights + SOC Playbook |
| 🛡️ **IOC EXTRACTOR** | Extract threat artifacts → Export STIX 2.1 JSON & CSV blocklists |
| 📱 **QUISHING & ATTACHMENTS** | Attachment malware hazard scanner & QR phishing radar |
| 📧 **HEADERS & ROUTE TRACER** | Header spoofing audit & MTA server hop route tracer |
| 🔗 **URL & TYPOSQUATTING** | Link threat scoring & Proactive lookalike domain generator |
| ⚙️ **SIEM RULE GENERATOR** | Generate YARA rules, Sigma YAML, and Gateway block lists |
| 🧪 **SANDBOX & QUIZ** | 1-Click attack vector templates & Interactive Analyst Quiz |
| 📦 **BULK CSV SCAN** | Batch process CSV email files with downloadable threat reports |
| 📊 **HISTORY & METRICS** | View session threat analytics and retrain ML model |