FROM python:3.14-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      nmap sqlmap ffuf curl jq netcat-openbsd dnsutils ca-certificates iptables util-linux \
 && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir requests

WORKDIR /work
