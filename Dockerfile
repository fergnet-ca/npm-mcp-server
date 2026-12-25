# Lightweight container for the Nginx Proxy Manager MCP server.
# One image; the transport is chosen at runtime via MCP_TRANSPORT (stdio|http).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN useradd --create-home --uid 10001 mcp

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py ./
COPY npm_mcp ./npm_mcp
COPY skills ./skills
COPY docs ./docs

USER mcp

ENV MCP_TRANSPORT=stdio
EXPOSE 8080

# Healthcheck is meaningful for the HTTP transport only; stdio mode passes trivially.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os,sys,urllib.request; t=os.environ.get('MCP_TRANSPORT','stdio'); sys.exit(0) if t!='http' else sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ.get('MCP_PORT','8080'), timeout=4).status==200 else 1)"

CMD ["python", "server.py"]