FROM python:3.11-slim
WORKDIR /app

RUN apt-get update && apt-get install -y curl && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Copy only the modules the backend needs (not the whole project)
COPY backend/   ./backend/
COPY ai_engine/ ./ai_engine/
COPY alerting/  ./alerting/

EXPOSE 8000

# Run from /app so "from backend.models import ..." resolves correctly
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
