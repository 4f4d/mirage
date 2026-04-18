FROM python:3.11-slim
RUN apt-get update && apt-get install -y gcc libssl-dev libffi-dev \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir opencanary scapy
RUN mkdir -p /var/log/opencanary
COPY opencanary.conf /etc/opencanary.conf
EXPOSE 80 21 3306 6379 8080
CMD ["opencanaryd", "--start", "--config=/etc/opencanary.conf"]
