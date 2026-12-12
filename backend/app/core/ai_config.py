import os


# Defaults to the bundled ollama service (docker compose --profile ai).
# Override in .env to point at Ollama on the host or another machine.
OLLAMA_BASE_URL = os.getenv(
    "OLLAMA_BASE_URL",
    "http://ollama:11434",
).rstrip("/")

OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:3b-instruct")

AI_ENABLED = os.getenv("AI_ENABLED", "true").lower() == "true"

# A 7B model is slower than the old 0.6B, especially on CPU-only hosts, so the
# default timeout is generous. Lower it in .env if you run on a GPU.
AI_REQUEST_TIMEOUT = int(
    os.getenv("AI_REQUEST_TIMEOUT", "300")
)