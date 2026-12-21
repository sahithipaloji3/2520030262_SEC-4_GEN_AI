# Agentic AI SOC — Phase 1 Setup (Member B)

## 1. Install Ollama and pull models
Download from https://ollama.com, then:
```
ollama pull llama3.1:8b        # use qwen2.5:7b or llama3.2:3b if RAM <= 8 GB
ollama pull nomic-embed-text
ollama run llama3.1:8b "Say hello"   # quick test, type /bye to exit
```

## 2. Python environment (Python 3.11 or 3.12)
```
python -m venv .venv
# Windows:  .venv\Scripts\activate
# Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env     # (Mac/Linux: cp .env.example .env) and edit OLLAMA_MODEL if needed
```

## 3. Run the LangGraph hello-world
```
python -m agents.hello_graph
```
Expected: a short summary of the fake SSH alert and the time taken.

## 4. Run the FastAPI skeleton
```
uvicorn backend.main:app --reload
```
Open http://127.0.0.1:8000/health and http://127.0.0.1:8000/alerts
(Swagger UI: http://127.0.0.1:8000/docs)

## 5. Git
```
git init
git add .
git commit -m "Phase 1 skeleton"
git remote add origin <your-repo-url>
git push -u origin main
```
