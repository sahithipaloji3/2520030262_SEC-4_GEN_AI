# Agentic AI-Based Intelligent Cybersecurity Threat Detection and Response System

A Security Operations Center (SOC) assistant that uses multiple AI agents to analyse security alerts, investigate them with evidence, and propose safe response actions. A human approves every risky action before it runs.

> **Status:** Phase 1 (Setup) in progress. See the [progress checklist](#progress-checklist).

---

## Table of Contents
1. [Overview](#overview)
2. [Architecture](#architecture)
3. [Tech Stack](#tech-stack)
4. [Team and Responsibilities](#team-and-responsibilities)
5. [Project Structure](#project-structure)
6. [Setup: Member A (Security and Lab)](#setup-member-a-security-and-lab)
7. [Setup: Member B (AI and Dashboard)](#setup-member-b-ai-and-dashboard)
8. [Shared Interfaces](#shared-interfaces)
9. [Roadmap](#roadmap)
10. [Progress Checklist](#progress-checklist)

---

## Overview

Traditional SOC tools generate a very large number of alerts, and analysts have little time to investigate each one. This project builds an **agentic AI pipeline** that:

- reads alerts from **Wazuh SIEM** and **Suricata IDS**,
- triages and investigates them using four cooperating **LangGraph agents**,
- grounds its reasoning in **MITRE ATT&CK** knowledge and an **attack graph** (users, machines, IPs),
- checks its own claims against evidence (to reduce hallucination),
- proposes a response (for example, blocking an IP) and **pauses for human approval**,
- defends itself against **prompt injection** hidden in logs, and enforces safety rules with **OPA** policies.

The research gaps this project targets: end-to-end detection-to-response (G1), realistic validation (G2), lower-cost hybrid ML + LLM processing (G3), safe and evidence-grounded agents (G4), and adaptation to unseen attacks (G5).

---

## Architecture

```mermaid
flowchart LR
    A[Test machines] --> B[Wazuh SIEM + Suricata]
    B --> C[MCP Server<br/>Member A]
    C --> D[Triage Agent]
    D --> E[Investigator Agent]
    E --> F[Verifier Agent]
    F --> G[Responder Agent]
    G --> H{Human approval}
    H -->|Approve| I[Action: block IP / undo]
    H -->|Reject| J[Logged, no action]
    I --> C
    M[(Memory:<br/>ATT&CK vectors +<br/>attack graph)] <--> E
    S[Safety:<br/>injection filter + OPA] -.-> D
    S -.-> G
    K[React Dashboard] <--> G
    R[Rule generator<br/>Wazuh / Sigma] --> B
    T[Atomic Red Team<br/>+ Caldera] --> A
```

**Agents (Member B)**

| Agent | Role |
|---|---|
| Triage | Scores and prioritises alerts; cheap filter first, LLM only for uncertain cases |
| Investigator | Calls tools, queries the attack graph, retrieves ATT&CK context |
| Verifier | Checks that every claim is backed by tool evidence |
| Responder | Proposes an action, then waits for human approve/reject |

**Security and lab components (Member A)**

| Component | Role |
|---|---|
| Wazuh + Suricata | Collect and raise alerts from the test machines |
| MCP server | Exposes tools to the agents: read alerts, check VirusTotal, block/undo IP |
| Rule generator | Writes new Wazuh/Sigma rules and tests them on replayed logs |
| Attack simulation | Atomic Red Team and MITRE Caldera generate real multi-step attacks |
| Poisoned logs | Logs with hidden prompt injections to test the AI's safety |
| Evaluation | Measures detection speed, response time, and false-alarm rate |

---

## Tech Stack

| Area | Tools |
|---|---|
| SIEM / IDS | Wazuh, Suricata (Docker) |
| Local LLM | Ollama (`llama3.1:8b`, `nomic-embed-text`) |
| Agent framework | LangGraph, LangChain |
| Tool layer | MCP server (Python), VirusTotal API |
| Memory | ChromaDB (vector), NetworkX (attack graph) |
| Safety | Log filter for prompt injection, Open Policy Agent (OPA) |
| Backend | Python 3.11+, FastAPI |
| Dashboard | React (Vite) |
| Attack simulation | Atomic Red Team, MITRE Caldera |

---

## Team and Responsibilities

| Member | Focus | Folders |
|---|---|---|
| **Member A** | Security and lab lead: Wazuh, Suricata, MCP server, response scripts, rule generation, attack simulation, metrics | `mcp_server/`, `lab/`, `rules/`, `attacks/` |
| **Member B** | AI and dashboard lead: Ollama, LangGraph agents, memory, safety layer, FastAPI, React dashboard | `agents/`, `memory/`, `safety/`, `backend/`, `dashboard/` |

Work on separate branches (`member-a`, `member-b`) and merge into `main` through pull requests. Both members work together on the checkpoints and on the final report and slides.

---

## Project Structure

```
agentic-soc/
├── lab/           # [A] Docker setup for Wazuh, Suricata, test machines
├── mcp_server/    # [A] MCP tools: alerts, VirusTotal, block/undo scripts
├── rules/         # [A] Generated Wazuh/Sigma rules and replay logs
├── attacks/       # [A] Atomic Red Team, Caldera, poisoned-log files
├── agents/        # [B] LangGraph agents (Triage, Investigator, Verifier, Responder)
├── backend/       # [B] FastAPI server
├── memory/        # [B] ATT&CK vector store and attack graph
├── safety/        # [B] Prompt-injection filter and OPA policies
├── dashboard/     # [B] React dashboard
├── data/          # Sample alerts for development
├── docs/          # JSON schemas, screenshots, notes
├── requirements.txt
├── .env.example
└── README.md
```

---

## Setup: Member A (Security and Lab)

> These are the planned steps. Member A should confirm versions, ports, and commands against the official Wazuh and Suricata documentation and update this section.

**Prerequisites:** Docker and Docker Compose, Git, Python 3.11+, at least 8 GB RAM free for the lab (Wazuh is heavy), and two test machines (VMs or containers).

**1. Wazuh SIEM (Docker, single node)**
```bash
git clone https://github.com/wazuh/wazuh-docker.git
cd wazuh-docker/single-node
# Linux only: sysctl -w vm.max_map_count=262144
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```
Open the Wazuh dashboard at `https://localhost` and log in with the credentials from the Wazuh Docker documentation. Change the default passwords.

**2. Suricata (Docker)**
Run Suricata in a container on the lab network interface and forward its `eve.json` alerts to Wazuh (Wazuh has a built-in Suricata decoder).

**3. Two test machines**
Install the Wazuh agent on both (VMs or containers) and point them to the Wazuh manager. Generate some activity (failed SSH logins, port scans).

**4. Phase 1 checkpoint**
Confirm that live logs from both machines appear in the Wazuh dashboard. Export one real alert as JSON and share it with Member B so the schemas in `docs/schemas.md` can be finalised.

**5. MCP server (Phase 2)**
Planned tools, names to be frozen with Member B:

| Tool | Purpose |
|---|---|
| `get_wazuh_alerts` | Read recent alerts from Wazuh |
| `check_virustotal` | Check an IP/hash reputation |
| `block_ip` | Block an IP (safe script, logged) |
| `undo_block` | Reverse a block |

Planned port: `8001`. Keep API keys (VirusTotal, Wazuh credentials) in `.env`, never in Git.

**6. Later phases:** rule generator (Phase 3), Atomic Red Team and Caldera plus poisoned logs (Phase 4), attack tests and metrics (Phase 5).

---

## Setup: Member B (AI and Dashboard)

**Prerequisites:** Python 3.11 or 3.12, Git, [Ollama](https://ollama.com).

```bash
# 1. Pull the local models
ollama pull llama3.1:8b          # use llama3.2:3b if RAM <= 8 GB
ollama pull nomic-embed-text

# 2. Create a virtual environment
python -m venv .venv
.venv\Scripts\activate           # Mac/Linux: source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment
copy .env.example .env           # Mac/Linux: cp .env.example .env
```

**Run the LangGraph hello-world agent**
```bash
python -m agents.hello_graph
```

**Run the backend**
```bash
uvicorn backend.main:app --reload
```
Then open `http://127.0.0.1:8000/health`, `/alerts`, and `/docs`.

> Never commit `.env`, API keys, or passwords. They are listed in `.gitignore`.

---

## Shared Interfaces

Both members rely on the same JSON formats and tool names, defined in [`docs/schemas.md`](docs/schemas.md).

- **Formats:** alert, tool call, tool result, action request
- **MCP tools:** `get_wazuh_alerts`, `check_virustotal`, `block_ip`, `undo_block`
- **Ports (proposed):** backend `8000`, MCP server `8001`, dashboard `5173`

These are drafts until both members freeze them at the Phase 2 checkpoint.

---

## Roadmap

| Phase | Weeks | Member A | Member B | Together |
|---|---|---|---|---|
| 1. Setup | 1–2 | Wazuh and Suricata in Docker, two test machines | Ollama, Python backend, LangGraph folder | Confirm live logs appear in Wazuh |
| 2. Tools and memory | 3–4 | MCP server (Wazuh alerts, VirusTotal), safe block/undo scripts | ATT&CK data in memory DB, attack graph | Lock tool names and JSON formats |
| 3. Core AI system | 5–7 | Rule generator for Wazuh/Sigma, test on replayed logs | Four LangGraph agents with human approval pause | Connect agents to MCP tools, test one full alert |
| 4. Safety and live attacks | 8–9 | Atomic Red Team and Caldera, poisoned logs | Injection filter, OPA rules | Run poisoned logs, confirm AI blocks the attempt |
| 5. Dashboard and final tests | 10–12 | Run all attack tests, measure speed, response time, false alarms | React dashboard (reasoning steps, attack graph, Approve/Reject) | Full demo test, split report and slides |

---

## Progress Checklist

### Phase 1: Setup

**Member A**
- [ ] Wazuh running in Docker
- [ ] Suricata running in Docker
- [ ] Two test machines connected
- [ ] Real alert JSON shared with Member B

**Member B**
- [x] Project folder structure created
- [x] LangGraph hello-world agent written
- [x] FastAPI skeleton written (`/health`, `/alerts`)
- [x] Draft JSON schemas written
- [ ] Ollama installed and models pulled
- [ ] Hello-world agent tested with Ollama
- [ ] Backend tested
- [ ] Schemas reviewed and agreed with Member A

**Together**
- [ ] Checkpoint: live logs from test machines visible in Wazuh

### Phase 2 to 5
Not started.

---

## Screenshots

_Add screenshots here once things are tested, for example `docs/screenshots/hello_graph_output.png` and `docs/screenshots/wazuh_dashboard.png`._

---

## References

Literature survey of 10 recent papers on agentic AI for SOC automation, LLM-based alert triage, RAG for threat investigation, and safe autonomous response. Details are in the project report.
