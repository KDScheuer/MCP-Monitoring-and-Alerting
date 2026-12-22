# The image for the MCP servers written in Python (mcp/alerts, mcp/proxmox): Python and the MCP SDK, nothing
# else. The code isn't in it: compose mounts each server's folder at /app, so a code change only restarts that
# container. Changing requirements.txt rebuilds both servers' images, so they move to it together.
FROM python:3.14.11-alpine
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONUNBUFFERED=1
COPY requirements.txt /tmp/
# --require-hashes: refuse any package whose hash isn't in the file. --only-binary: run no package's build code.
RUN pip install --no-cache-dir --root-user-action=ignore --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt
USER 65534:65534
WORKDIR /app
