"""AcquireKit agent for Amazon Bedrock AgentCore Runtime.

The agent runs the assessment flow with Claude on Bedrock and calls the five
Lambda tools through an AgentCore Gateway. It never touches an acquired account
itself: the Gateway tools hold that access.

Needs the ``agent`` extra: ``pip install "acquirekit[agent]"``.
"""
