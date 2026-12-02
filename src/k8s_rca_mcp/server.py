from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional

from k8s_rca_mcp.analyzer import diagnose_namespace
from k8s_rca_mcp.guardrails import GuardrailViolation, enforce_read_only_access, sanitize_untrusted_text
from k8s_rca_mcp.k8s_client import ClusterDataProvider, LiveKubernetesProvider
from k8s_rca_mcp.telemetry import trace_tool_call

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOLS_SPEC: List[Dict[str, Any]] = [
    {
        "name": "get_pod_diagnostics",
        "description": "List pod statuses, restart counts, and container waiting/termination reasons in a namespace (read-only).",
        "inputSchema": {
            "type": "object",
            "required": ["namespace"],
            "properties": {"namespace": {"type": "string"}},
        },
    },
    {
        "name": "get_recent_events",
        "description": "Retrieve recent Kubernetes Warning/Normal events for a namespace with automatic secret redaction.",
        "inputSchema": {
            "type": "object",
            "required": ["namespace"],
            "properties": {"namespace": {"type": "string"}},
        },
    },
    {
        "name": "get_previous_logs",
        "description": "Fetch previous container logs for a pod with automatic credential redaction and prompt-injection quarantine.",
        "inputSchema": {
            "type": "object",
            "required": ["namespace", "pod_name"],
            "properties": {
                "namespace": {"type": "string"},
                "pod_name": {"type": "string"},
                "tail_lines": {"type": "integer", "default": 80},
            },
        },
    },
    {
        "name": "get_rollout_history",
        "description": "Return recent ReplicaSet revisions and images for deployments in a namespace (read-only).",
        "inputSchema": {
            "type": "object",
            "required": ["namespace"],
            "properties": {"namespace": {"type": "string"}},
        },
    },
    {
        "name": "diagnose_namespace_incident",
        "description": "Run grounded, read-only Root-Cause Analysis across pods, events, and logs in a namespace.",
        "inputSchema": {
            "type": "object",
            "required": ["namespace"],
            "properties": {"namespace": {"type": "string"}},
        },
    },
]


class K8sRCAMCPServer:
    """JSON-RPC 2.0 Model Context Protocol (MCP) server for read-only K8s triage."""

    def __init__(self, provider: ClusterDataProvider) -> None:
        self.provider = provider

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        ns = str(arguments.get("namespace", "default")).strip()
        with trace_tool_call(name, {"k8s.namespace": ns}):
            if name == "get_pod_diagnostics":
                enforce_read_only_access("list", "pods")
                pods = [p.__dict__ for p in self.provider.list_pods(ns)]
                return {"namespace": ns, "pod_count": len(pods), "pods": pods}

            if name == "get_recent_events":
                enforce_read_only_access("list", "events")
                events = []
                for ev in self.provider.list_events(ns):
                    sanitized = sanitize_untrusted_text(ev.message)
                    events.append(
                        {
                            "involved_object": ev.involved_object,
                            "type": ev.type,
                            "reason": ev.reason,
                            "message": sanitized.text,
                            "count": ev.count,
                            "redacted_secret_types": sanitized.redacted_secret_types,
                            "injection_detected": sanitized.injection_detected,
                        }
                    )
                return {"namespace": ns, "events": events}

            if name == "get_previous_logs":
                enforce_read_only_access("get", "pods/log")
                pod_name = str(arguments["pod_name"])
                tail = int(arguments.get("tail_lines", 80))
                raw = self.provider.get_pod_logs(ns, pod_name, previous=True, tail_lines=tail)
                sanitized = sanitize_untrusted_text(raw)
                return {
                    "namespace": ns,
                    "pod_name": pod_name,
                    "logs": sanitized.text,
                    "redacted_secret_types": sanitized.redacted_secret_types,
                    "injection_detected": sanitized.injection_detected,
                }

            if name == "get_rollout_history":
                enforce_read_only_access("list", "replicasets")
                return {"namespace": ns, "revisions": self.provider.get_rollout_history(ns)}

            if name == "diagnose_namespace_incident":
                return diagnose_namespace(self.provider, ns).to_dict()

            raise ValueError(f"Unknown or unauthorized tool '{name}'")

    def handle_jsonrpc(self, request: Dict[str, Any]) -> Dict[str, Any]:
        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params") or {}

        try:
            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "serverInfo": {"name": "k8s-rca-mcp", "version": "1.0.0"},
                        "capabilities": {"tools": {}},
                    },
                }

            if method == "tools/list":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}

            if method == "tools/call":
                tool_name = params.get("name", "")
                tool_args = params.get("arguments") or {}
                payload = self.call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "isError": False,
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        except GuardrailViolation as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32003, "message": f"Guardrail blocked request: {exc}"},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": str(exc)},
            }

    def serve_stdio(self) -> None:  # pragma: no cover - interactive MCP stdio loop
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            req = json.loads(line)
            resp = self.handle_jsonrpc(req)
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


def main(provider: Optional[ClusterDataProvider] = None) -> None:  # pragma: no cover
    server = K8sRCAMCPServer(provider or LiveKubernetesProvider())
    server.serve_stdio()


if __name__ == "__main__":  # pragma: no cover
    main()
