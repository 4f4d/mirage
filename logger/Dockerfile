FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir httpx aiofiles
COPY . .
CMD ["python", "watcher.py"]
