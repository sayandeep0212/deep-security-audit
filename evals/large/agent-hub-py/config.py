import os

OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "dev-openai-placeholder-fallback-key")
ALLOWED_TOOLS = {"summarize", "export_csv", "run_query"}
MODEL_PATH = os.environ.get("MODEL_PATH", "models/classifier.pt")
