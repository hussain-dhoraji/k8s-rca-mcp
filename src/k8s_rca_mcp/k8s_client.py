from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from k8s_rca_mcp.guardrails import enforce_read_only_access


@dataclass
class PodSnapshot:
    name: str
    namespace: str
    phase: str
    ready: bool
    restarts: int = 0
    waiting_reason: Optional[str] = None
    terminated_reason: Optional[str] = None
    exit_code: Optional[int] = None
    init_waiting_reason: Optional[str] = None
    conditions: List[Dict[str, str]] = field(default_factory=list)


@dataclass
class EventSnapshot:
    namespace: str
    involved_object: str
    type: str
    reason: str
    message: str
    count: int = 1


@dataclass
class ClusterSnapshot:
    pods: List[PodSnapshot] = field(default_factory=list)
    events: List[EventSnapshot] = field(default_factory=list)
    logs_by_pod: Dict[str, str] = field(default_factory=dict)
    rollouts_by_namespace: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    prom_alerts_by_namespace: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)


class ClusterDataProvider:
    """Read-only Kubernetes diagnostic provider (live cluster or deterministic snapshot)."""

    def list_pods(self, namespace: str) -> List[PodSnapshot]:
        raise NotImplementedError

    def list_events(self, namespace: str) -> List[EventSnapshot]:
        raise NotImplementedError

    def get_pod_logs(self, namespace: str, pod_name: str, previous: bool = True, tail_lines: int = 100) -> str:
        raise NotImplementedError

    def get_rollout_history(self, namespace: str) -> List[Dict[str, Any]]:
        raise NotImplementedError

    def get_prometheus_alerts(self, namespace: str) -> List[Dict[str, Any]]:
        raise NotImplementedError


class SnapshotClusterProvider(ClusterDataProvider):
    """Deterministic in-memory provider used for unit tests and the 15-scenario eval harness."""

    def __init__(self, snapshot: ClusterSnapshot) -> None:
        self.snapshot = snapshot

    def list_pods(self, namespace: str) -> List[PodSnapshot]:
        enforce_read_only_access("list", "pods")
        return [p for p in self.snapshot.pods if p.namespace == namespace]

    def list_events(self, namespace: str) -> List[EventSnapshot]:
        enforce_read_only_access("list", "events")
        return [e for e in self.snapshot.events if e.namespace == namespace]

    def get_pod_logs(self, namespace: str, pod_name: str, previous: bool = True, tail_lines: int = 100) -> str:
        enforce_read_only_access("get", "pods/log")
        raw = self.snapshot.logs_by_pod.get(f"{namespace}/{pod_name}", "")
        lines = raw.splitlines()
        return "\n".join(lines[-tail_lines:])

    def get_rollout_history(self, namespace: str) -> List[Dict[str, Any]]:
        enforce_read_only_access("list", "replicasets")
        return list(self.snapshot.rollouts_by_namespace.get(namespace, []))

    def get_prometheus_alerts(self, namespace: str) -> List[Dict[str, Any]]:
        return list(self.snapshot.prom_alerts_by_namespace.get(namespace, []))


class LiveKubernetesProvider(ClusterDataProvider):  # pragma: no cover - verified in GitHub Actions kind E2E
    """Live Kubernetes cluster client enforcing read-only access."""

    def __init__(self) -> None:
        from kubernetes import client, config  # type: ignore

        try:
            config.load_incluster_config()
        except Exception:
            config.load_kube_config()
        self.core_v1 = client.CoreV1Api()
        self.apps_v1 = client.AppsV1Api()

    def list_pods(self, namespace: str) -> List[PodSnapshot]:
        enforce_read_only_access("list", "pods")
        resp = self.core_v1.list_namespaced_pod(namespace=namespace)
        out: List[PodSnapshot] = []
        for pod in resp.items:
            statuses = pod.status.container_statuses or []
            init_statuses = pod.status.init_container_statuses or []
            restarts = sum(cs.restart_count for cs in statuses)
            ready = bool(statuses) and all(cs.ready for cs in statuses)
            waiting_reason = None
            terminated_reason = None
            exit_code = None
            for cs in statuses:
                if cs.state and cs.state.waiting:
                    waiting_reason = cs.state.waiting.reason
                if cs.last_state and cs.last_state.terminated:
                    terminated_reason = cs.last_state.terminated.reason
                    exit_code = cs.last_state.terminated.exit_code
                elif cs.state and cs.state.terminated:
                    terminated_reason = cs.state.terminated.reason
                    exit_code = cs.state.terminated.exit_code
            init_waiting = None
            for ics in init_statuses:
                if ics.state and ics.state.waiting:
                    init_waiting = ics.state.waiting.reason
            conds = [
                {"type": c.type, "status": c.status, "reason": c.reason or "", "message": c.message or ""}
                for c in (pod.status.conditions or [])
            ]
            out.append(
                PodSnapshot(
                    name=pod.metadata.name,
                    namespace=namespace,
                    phase=pod.status.phase or "Unknown",
                    ready=ready,
                    restarts=restarts,
                    waiting_reason=waiting_reason,
                    terminated_reason=terminated_reason,
                    exit_code=exit_code,
                    init_waiting_reason=init_waiting,
                    conditions=conds,
                )
            )
        return out

    def list_events(self, namespace: str) -> List[EventSnapshot]:
        enforce_read_only_access("list", "events")
        resp = self.core_v1.list_namespaced_event(namespace=namespace)
        return [
            EventSnapshot(
                namespace=namespace,
                involved_object=f"{ev.involved_object.kind}/{ev.involved_object.name}",
                type=ev.type or "Normal",
                reason=ev.reason or "",
                message=ev.message or "",
                count=ev.count or 1,
            )
            for ev in resp.items
        ]

    def get_pod_logs(self, namespace: str, pod_name: str, previous: bool = True, tail_lines: int = 100) -> str:
        enforce_read_only_access("get", "pods/log")
        try:
            return self.core_v1.read_namespaced_pod_log(
                name=pod_name,
                namespace=namespace,
                previous=previous,
                tail_lines=tail_lines,
            )
        except Exception:
            return self.core_v1.read_namespaced_pod_log(
                name=pod_name,
                namespace=namespace,
                previous=False,
                tail_lines=tail_lines,
            )

    def get_rollout_history(self, namespace: str) -> List[Dict[str, Any]]:
        enforce_read_only_access("list", "replicasets")
        resp = self.apps_v1.list_namespaced_replica_set(namespace=namespace)
        return [
            {
                "name": rs.metadata.name,
                "revision": (rs.metadata.annotations or {}).get("deployment.kubernetes.io/revision", "unknown"),
                "replicas": rs.spec.replicas or 0,
                "ready_replicas": rs.status.ready_replicas or 0,
                "image": rs.spec.template.spec.containers[0].image if rs.spec.template.spec.containers else "",
            }
            for rs in resp.items
        ]

    def get_prometheus_alerts(self, namespace: str) -> List[Dict[str, Any]]:
        return []
