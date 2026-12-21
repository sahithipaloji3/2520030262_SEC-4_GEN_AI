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
6. [Setup (Member B part)](#setup-member-b-part)
7. [Shared Interfaces](#shared-interfaces)
8. [Roadmap](#roadmap)
9. [Progress Checklist](#progress-checklist)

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
    M[(Memory:<br/>ATT&CK vectors +<br/>attack graph)] <--> E
    S[Safety:<br/>injection filter + OPA] -.-> D
    S -.-> G
    K[React Dashboard] <--> G
```

**Agents**

| Agent | Role |
|---|---|
| Triage | Scores and prioritises alerts; cheap filter first, LLM only for uncertain cases |
| Investigator | Calls tools, queries the attack graph, retrieves ATT&CK context |
| Verifier | Checks that every claim is backed by tool evidence |
| Responder | Proposes an action, then waits for human approve/reject |

---

## Tech Stack

| Area | Tools |
|---|---|
| SIEM / IDS | Wazuh, Suricata (Docker) |
| Local LLM | Ollama (`llama3.1:8b`, `nomic-embed-text`) |
| Agent framework | LangGraph, LangChain |
| Tool layer | MCP server, VirusTotal API |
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

Work on separate branches (`member-a`, `member-b`) and merge into `main` through pull requests.

---

## Project Structure

```
agentic-soc/
├── agents/        # LangGraph agents (Triage, Investigator, Verifier, Responder)
├── backend/       # FastAPI server
├── memory/        # ATT&CK vector store and attack graph
├── safety/        # Prompt-injection filter and OPA policies
├── dashboard/     # React dashboard
├── data/          # Sample alerts for development
├── docs/          # JSON schemas, screenshots, notes
├── requirements.txt
├── .env.example
└── README.md
```

---

## Setup (Member B part)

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

These are drafts until both members freeze them at the Phase 2 checkpoint.

---

## Roadmap

| Phase | Weeks | Member A | Member B |
|---|---|---|---|
| 1. Setup | 1–2 | Wazuh, Suricata, test machines | Ollama, Python backend, LangGraph folder |
| 2. Tools and memory | 3–4 | MCP server, VirusTotal, block/undo scripts | ATT&CK data, memory DB, attack graph |
| 3. Core AI system | 5–7 | Rule generator (Wazuh/Sigma) | Four LangGraph agents with approval pause |
| 4. Safety and live attacks | 8–9 | Atomic Red Team, Caldera, poisoned logs | Injection filter, OPA rules |
| 5. Dashboard and final tests | 10–12 | Run attack tests, collect metrics | React dashboard, final report parts |

---

## Progress Checklist

### Phase 1: Setup (Member B)
- [x] Project folder structure created
- [x] LangGraph hello-world agent written
- [x] FastAPI skeleton written (`/health`, `/alerts`)
- [x] Draft JSON schemas written
- [ ] Ollama installed and models pulled
- [ ] Hello-world agent tested with Ollama
- [ ] Backend tested
- [ ] Schemas reviewed and agreed with Member A
- [ ] Checkpoint: live logs from test machines visible in Wazuh

### Phase 2 to 5
Not started.

---

## Screenshots

_Add screenshots here once the code is tested, for example `docs/screenshots/hello_graph_output.png`._

---

## References

Literature survey of 10 recent papers on agentic AI for SOC automation, LLM-based alert triage, RAG for threat investigation, and safe autonomous response. Details are in the project report.
