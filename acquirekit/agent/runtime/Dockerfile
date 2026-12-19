# AcquireKit agent for Amazon Bedrock AgentCore Runtime. Build context: the repository root.
#   docker build --platform linux/arm64 -f acquirekit/agent/runtime/Dockerfile -t acquirekit-agent .
# AgentCore Runtime runs arm64 containers by default.
# Base image: python 3.13-slim-bookworm, multi-arch index digest checked on 2026-12-18.
# Update the digest on purpose (and re-run pip-audit); never use a floating tag.
FROM --platform=linux/arm64 public.ecr.aws/docker/library/python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY acquirekit/agent/runtime/requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt && rm /tmp/requirements.txt

# Only what the agent imports. The tools run in Lambda, not here.
COPY acquirekit/__init__.py acquirekit/__init__.py
COPY acquirekit/agent/__init__.py acquirekit/agent/errors.py acquirekit/agent/logging_config.py acquirekit/agent/verbs.py acquirekit/agent/bedrock_config.py acquirekit/agent/
COPY acquirekit/agent/prompts/system_prompt.txt acquirekit/agent/prompts/system_prompt.txt
COPY acquirekit/agent/runtime/__init__.py acquirekit/agent/runtime/settings.py acquirekit/agent/runtime/agent.py acquirekit/agent/runtime/app.py acquirekit/agent/runtime/

RUN useradd --system --uid 10001 --no-create-home agent
USER 10001

EXPOSE 8080
CMD ["opentelemetry-instrument", "python", "-m", "acquirekit.agent.runtime.app"]
