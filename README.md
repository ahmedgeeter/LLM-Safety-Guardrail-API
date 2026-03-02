# 🛡️ LLM Safety Guardrail API

A lightweight, production-ready middleware API built with **FastAPI**. 

I developed this microservice to act as a first line of defense for AI applications. It intercepts and evaluates user prompts for malicious intents (like Prompt Injection or Jailbreaks) *before* they ever reach your core Large Language Model (LLM).

## 💡 Why I built this
When deploying AI in production, safety is just as important as accuracy. Relying solely on the LLM to filter bad inputs is risky and expensive. This API acts as an independent safety layer to ensure your AI behaves reliably.

## ✨ Key Features
* ⚡ **Lightning Fast:** Built on FastAPI with asynchronous endpoints to add near-zero latency to your LLM calls.
* 🔒 **Prompt Auditing:** Real-time detection of jailbreak attempts and malicious patterns.
* 🐳 **Docker-Ready:** Fully containerized. You can drop it into any existing infrastructure.
* 🛠️ **Developer Friendly:** Clean code, typed with Pydantic, and easy to extend with ML classifiers.

## 🚀 Quick Start

**1. Run Locally (Python)**
```bash
git clone [https://github.com/ahmedgeeter/LLM-Safety-Guardrail-API.git](https://github.com/ahmedgeeter/LLM-Safety-Guardrail-API.git)
cd LLM-Safety-Guardrail-API
pip install -r requirements.txt
uvicorn main:app --reload --port 8080