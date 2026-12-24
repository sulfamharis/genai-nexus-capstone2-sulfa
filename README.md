# GenAI Nexus Capstone 2 – Incident Response Agent

An MCP-based AI incident response assistant for the Veldra operations data pack.

## Requirements
- Python 3.10+
- Gemini API key (store locally in `.env`; never commit it)

## Setup

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

Add your Gemini API key to `.env`. The `data/` folder is local-only and is excluded from Git.

## Status
Implementation in progress.
