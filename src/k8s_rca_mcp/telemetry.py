from __future__ import annotations

from contextlib import contextmanager
from typing import Dict, Iterator, Optional

try:
    from opentelemetry import trace  # type: ignore
except ImportError:  # pragma: no cover - optional OTel SDK
    trace = None


@contextmanager
def trace_tool_call(tool_name: str, attributes: Optional[Dict[str, str]] = None) -> Iterator[None]:
    """Emit an OpenTelemetry span for MCP tool execution when OTel SDK is configured."""
    if trace is None:
        yield
        return
    tracer = trace.get_tracer("k8s-rca-mcp")
    with tracer.start_as_current_span(f"mcp.tool.{tool_name}") as span:
        if attributes:
            for k, v in attributes.items():
                span.set_attribute(k, v)
        yield
