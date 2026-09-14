"""Base contract every workflow agent implements."""

from __future__ import annotations

from abc import ABC, abstractmethod

from src.agents.context import WorkflowContext


class BaseAgent(ABC):
    """A single specialized step in the agent workflow.

    Every agent takes the shared `WorkflowContext`, does its one job, and
    returns the (mutated) context for the next agent in the chain.
    """

    name: str = "base-agent"

    @abstractmethod
    async def run(self, context: WorkflowContext) -> WorkflowContext: ...
