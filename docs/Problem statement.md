# Problem Statement

## The question

What happens when an increasingly capable AI agent can use almost any enterprise tool, but the enterprise cannot blindly trust the agent?

## Background

AI agents increasingly interact with external tools, APIs and enterprise systems, often through the Model Context Protocol (MCP). Tool availability does not imply permission to execute an operation. An agent can hallucinate, be manipulated through prompt injection, or act beyond the intent of the user who started it.

## Core problem

Authorization decisions made by, or influenced by, the agent's own reasoning cannot be trusted. The agent must be treated as an untrusted requester.

## Proposed approach

An identity-aware security layer between agents and enterprise tools that:

- evaluates every request against deterministic policy, independently of the agent's reasoning
- enforces least privilege
- supports human approval for sensitive operations
- records every decision in an audit log

## Goals

- Deterministic, explainable authorization decisions
- Default-deny behavior
- Auditable agent actions

## Non-goals

- A production-ready enterprise product
- Replacing identity providers or existing IAM systems
- Detecting malicious prompts (the layer assumes the agent may already be compromised)

## Related work

See [research-notes.md](Research%20notes.md).
