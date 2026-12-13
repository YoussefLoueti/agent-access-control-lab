# Problem Statement

## The question

What happens when an increasingly capable AI agent can use almost any enterprise tool, but the enterprise cannot blindly trust the agent?

## Background

AI agents increasingly interact with external tools, APIs, and enterprise systems. Protocols such as the Model Context Protocol (MCP) make these integrations easier, but tool availability does not imply permission to execute an operation.

An agent may misunderstand a task, be manipulated through prompt injection, or request actions beyond the user's intended authority. Even a well-intentioned agent should not be trusted to decide the limits of its own permissions.

## Core problem

Traditional tool integrations often rely on the agent or its surrounding application to determine which capabilities should be used. This creates a security gap when the agent can request sensitive operations without an independent enforcement layer.

The agent must therefore be treated as an untrusted requester. Authorization must be enforced outside the agent's reasoning process.

## Proposed approach

Agent Access Control Lab explores a security gateway between AI agents and external tools.

The gateway:

- Receives requests with identity supplied by trusted application code.
- Validates requested tools and operations against a trusted registry.
- Evaluates requests using deterministic, default-deny policies.
- Routes sensitive requests through a human approval workflow.
- Controls whether execution can proceed.
- Records authorization decisions, reviews, and execution outcomes.

The authorization decision does not depend on an LLM.

## Goals

- Enforce authorization independently of agent reasoning.
- Apply least-privilege and default-deny principles.
- Make authorization decisions deterministic and explainable.
- Bind human approval to the exact request being reviewed.
- Maintain an audit trail across the request lifecycle.
- Establish a foundation for secure integration with real tools and enterprise services.

## Non-goals

- Building a production-ready enterprise security product.
- Replacing existing identity providers or enterprise IAM systems.
- Detecting or preventing prompt injection inside the agent itself.
- Implementing a general-purpose agent framework.
- Claiming production-grade security, persistence, or integrations in the current prototype.

## Current scope

The v0.3 prototype demonstrates the core authorization and request lifecycle in-process.

It includes a policy engine, tool registry, Gateway orchestration, approval workflow, local JSONL audit logging, and a mock executor.

Agent authentication, authenticated reviewer identity, persistent state, real MCP/HTTP transports, and real external tool execution remain outside the current implementation.

## Related work

See [Research notes](Research%20notes.md).
