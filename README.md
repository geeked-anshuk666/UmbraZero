# Umbra Zero 🛡️

<div align="center">
  <h3>Autonomous Security Operations Center (ASOC)</h3>
  <p><strong>Powered by DigitalOcean Gradient AI</strong></p>
</div>

<p align="center">
  <img src="https://img.shields.io/badge/Status-Production%20Ready-success" alt="Status" />
  <img src="https://img.shields.io/badge/Python-3.10+-blue" alt="Python" />
  <img src="https://img.shields.io/badge/FastAPI-0.109+-teal" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Docker-Enabled-blue" alt="Docker" />
  <img src="https://img.shields.io/badge/License-MIT-green" alt="License" />
</p>

---

## 🚀 The Problem

Shadow APIs (undocumented endpoints) are the #1 attack vector in modern microservice architectures. Traditional tools rely on passive alerting that surfaces *days* after a leak happens. **MTTR (Mean Time To Remediation)** is currently measured in weeks, leaving perimeters exposed while DevOps teams manually triage alerts and write firewall rules.

## 🛡️ The Solution: Umbra Zero

**Umbra Zero** shifts API security from reactive alerting to **active, autonomous defense**. 
Operating at the edge, it monitors network traffic, detects shadow routes, analyzes intent via LLMs, and deploys mitigation configurations automatically. *Zero configuration required.*

### 🧠 The Autonomous Agents

Umbra Zero is driven by a two-agent architecture working in tandem:

**1. Admin_Sentinel (The Triage Analyst)**
- Intercepts raw logs and evaluates API traffic intent against baselines.
- Calculates an immediate CVSS base score.
- Drops False Positives instantly, saving 80% on downstream remediation compute costs.

**2. System_Forge (The DevSecOps Engineer)**
- Awakens only when a true positive threat is confirmed.
- Generates 9-layer Defense-in-Depth IaC outputs instantly.
- Crafts Terraform configurations, Kubernetes NetworkPolicies, Nginx Lua scripts, and Cloudflare WAF rules to seal the perimeter.

---

## 🛠️ Architecture

Built for scale, speed, and security:

- **AI Core**: DigitalOcean Gradient AI (`llama3.3-70b-instruct`)
- **Backend**: FastAPI (Python, Async)
- **Database**: PostgreSQL via SQLAlchemy (Local fallback to SQLite)
- **Real-time UX**: Server-Sent Events (SSE) for raw token streams
- **Frontend**: Lightweight Jinja2 + TailwindCSS + Alpine.js 

---

## 🏗️ Quickstart (Local Development)

### 1. Prerequisites
- Python 3.10+
- DigitalOcean Gradient Model Access Key (`DO_API_KEY`)

### 2. Setup Env
```bash
git clone https://github.com/your-username/UmbraZero
cd UmbraZero

# Python Virtual Environment
python -m venv .venv
source .venv/bin/activate # Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Environment Setup
cp .env.example .env
# Edit .env and append your DO_API_KEY
```

### 3. Launch the War Room
```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000
```
Navigate to `http://localhost:8000` to enter the command console.

---

## ☁️ Deployment (Production)

Umbra Zero is a **DO Native** application. It supports zero-downtime deployments via the DigitalOcean App Platform and heavily leverages Managed PostgreSQL.

### Using Docker
A production-grade, non-root, multi-stage `Dockerfile` is included.
```bash
docker build -t umbra-zero .
docker run -p 8080:8080 -e DO_API_KEY=your_key umbra-zero
```

### 1-Click DigitalOcean Deploy
Deploy directly into your DigitalOcean ecosystem using the provided `app.yaml`:

[![Deploy to DO](https://www.deploytodo.com/do-btn-blue.svg)](https://cloud.digitalocean.com/apps/new?repo=https://github.com/your-username/UmbraZero/tree/main)

---

## 🛡️ Security Posture

- **Least Privilege**: The Docker container executes natively as `appuser`, avoiding root exploits.
- **Database Segregation**: Async SQLAlchemy engine protects against primary thread blocking.
- **Artifact Control**: `.dockerignore` restricts local secrets from reaching the runtime image.

---

**MIT License** | Engineered for the **DigitalOcean Gradient AI Hackathon 2026**
