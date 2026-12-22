# The image for the Python code on this LXC: the MCP servers (mcp/alerts, mcp/proxmox) and the nightly run
# (services/nightly). Python, the MCP SDK and the Anthropic SDK, nothing else. The code isn't in it: compose
# mounts each one's folder at /app, so a code change only restarts that container. Changing requirements.txt
# rebuilds every image built from here, so they move to it together.
FROM python:3.14.11-alpine
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONUNBUFFERED=1
COPY requirements.txt /tmp/
# --require-hashes: refuse any package whose hash isn't in the file. --only-binary: run no package's build code.
RUN pip install --no-cache-dir --root-user-action=ignore --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt
USER 65534:65534
WORKDIR /app
