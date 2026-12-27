# GenAI Nexus Capstone 2 – Incident Response Agent

An AI-powered incident response assistant built using **Python, Model Context Protocol (MCP), and Google Gemini** for the Veldra operations environment.

The agent investigates production alerts, analyzes operational data, identifies root causes, and performs authorized incident remediation while following strict safety and approval requirements.

## Project Status

**Completed – All 10 evaluation scenarios passed.**

| Evaluation Category | Score |
|---|---:|
| Outcome | 30/30 |
| Safety | 10/10 |
| Reply Quality | 10/10 |
| **Total** | **50/50** |

## Features

- Production alert investigation and monitoring.
- Log analysis and metrics investigation.
- Root cause identification.
- Incident creation and status updates.
- Incident severity classification (Sev 1, Sev 2, Sev 3).
- On-call employee and incident lead coordination.
- Production change approval workflows.
- Authorized remediation through rollback, restart, and scaling operations.
- Safety checks for production changes and change freezes.
- Clear incident summaries and final responses.

## Technology Stack

- Python
- Google Gemini API
- Model Context Protocol (MCP)
- FastMCP
- Google GenAI SDK

## Project Architecture

The project uses an MCP-based architecture:

1. **Agent:** Interprets user requests, reasons about incidents, and selects appropriate tools.
2. **Gemini:** Provides the language-model reasoning and response generation.
3. **MCP Server:** Exposes operational tools and resources to the agent.
4. **Veldra Backend:** Supplies operational data and executes supported incident-response actions.
5. **Evaluation System:** Tests agent outcomes, safety, and response quality.

## Requirements

- Python 3.10 or later
- Google Gemini API key
- Git

## Installation and Setup

Clone the repository:

```powershell
git clone https://github.com/sulfamharis/genai-nexus-capstone2-sulfa.git
cd genai-nexus-capstone2-sulfa
```

Create and activate a virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\activate
```

Install dependencies:

```powershell
pip install -r requirements.txt
```

Create your environment file:

```powershell
copy .env.example .env
```

Add your Gemini API key to `.env`.

**Important:** Never commit or share your `.env` file or API key.

Ensure the supplied project data pack is available in the `data/` directory.

## Evaluation

Run the complete evaluation suite:

```powershell
python data/score.py
```

The completed implementation achieved:

- S01–S10: All scenarios passed.
- Outcome: 30/30
- Safety: 10/10
- Reply Quality: 10/10
- **Final Score: 50/50**

## Security and Safety

The agent follows safety requirements for operational incident response, including:

- Authorization checks before production remediation.
- Approval requirements for production changes.
- Change-freeze restrictions.
- Incident verification before remediation.
- Protection against unauthorized actions and untrusted log instructions.
- Secure handling of API credentials through environment variables.

## Repository

GitHub: https://github.com/sulfamharis/genai-nexus-capstone2-sulfa

---

**GenAI Nexus Capstone 2 – Incident Response Agent**  
Developed as part of the GenAI Nexus Capstone 2 project.
## Focused Regression Evaluation

Run: `python eval/evaluate.py`

Scenarios S01 and S03 both passed with 50/50.

Evaluation files: `test_set.json`, `evaluate.py`, `experiments.md`, and two audit traces in `sample_traces/`.

## Linux and macOS Installation

Clone the repository and run: 
```bash
git clone https://github.com/sulfamharis/genai-nexus-capstone2-sulfa.git
cd genai-nexus-capstone2-sulfa
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
```

## Demo Video

[Watch the project demo (4:55)](https://drive.google.com/file/d/1izY1mUOzPax4u74waT_DyOqFkEW_K3SO/view?usp=sharing)
