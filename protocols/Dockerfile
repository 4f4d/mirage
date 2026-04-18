# protocols/Dockerfile
# MIRAGE Interactive Shell Server
# Lightweight Python container with asyncssh for the demo SSH server.
# Only copies the protocol engine code — does NOT need FastAPI/Pydantic.

FROM python:3.11-slim

WORKDIR /app

# Install openssh-client for ssh-keygen + dependencies
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Install only what the interactive server needs
RUN pip install --no-cache-dir asyncssh httpx

# Copy protocol engine code (all 4 protocols)
COPY protocols/ /app/protocols/

# Generate SSH host key at build time (avoids asyncssh key gen bug)
RUN mkdir -p /etc/mirage && \
    ssh-keygen -t rsa -b 2048 -f /etc/mirage/ssh_host_key -N "" -q

EXPOSE 2222

CMD ["python", "-u", "/app/protocols/interactive_server.py"]
