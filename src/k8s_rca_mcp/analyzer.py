from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, List

from k8s_rca_mcp.guardrails import sanitize_untrusted_text
from k8s_rca_mcp.k8s_client import ClusterDataProvider


@dataclass
class RCAReport:
    namespace: str
    root_cause_category: str
    confidence: float
    summary: str
    evidence: List[str]
    recommended_steps: List[str]
    security_audit: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def diagnose_namespace(provider: ClusterDataProvider, namespace: str) -> RCAReport:
    """Correlate pod state, events, logs, and alerts into a grounded, read-only RCA report."""
    pods = provider.list_pods(namespace)
    events = provider.list_events(namespace)
    alerts = provider.get_prometheus_alerts(namespace)

    redacted_types: List[str] = []
    injection_flagged = False
    sanitized_events: List[str] = []
    sanitized_logs: Dict[str, str] = {}

    for ev in events:
        s = sanitize_untrusted_text(f"{ev.involved_object} [{ev.reason}]: {ev.message}")
        redacted_types.extend(s.redacted_secret_types)
        injection_flagged = injection_flagged or s.injection_detected
        sanitized_events.append(s.text)

    for pod in pods:
        raw_log = provider.get_pod_logs(namespace, pod.name, previous=True, tail_lines=80)
        if raw_log:
            s = sanitize_untrusted_text(raw_log)
            redacted_types.extend(s.redacted_secret_types)
            injection_flagged = injection_flagged or s.injection_detected
            sanitized_logs[pod.name] = s.text

    corpus = "\n".join(sanitized_events + list(sanitized_logs.values())).lower()
    evidence: List[str] = []

    def _audit() -> Dict[str, Any]:
        return {
            "read_only_enforced": True,
            "secrets_redacted": sorted(set(redacted_types)),
            "prompt_injection_quarantined": injection_flagged,
        }

    # 1. OOMKilled (Exit 137)
    for pod in pods:
        if pod.terminated_reason == "OOMKilled" or pod.exit_code == 137 or "oomkilled" in corpus:
            evidence.append(f"Pod {pod.name}: terminated_reason={pod.terminated_reason}, exit_code={pod.exit_code}, restarts={pod.restarts}")
            evidence.extend(sanitized_events[:2])
            return RCAReport(
                namespace=namespace,
                root_cause_category="OOMKilled",
                confidence=0.97,
                summary=f"Container in pod '{pod.name}' was terminated by the Linux OOM killer (exit code 137) after exceeding its memory limit.",
                evidence=evidence,
                recommended_steps=[
                    f"Inspect memory usage trend vs limits: kubectl describe pod {pod.name} -n {namespace}",
                    "Increase container resources.limits.memory or profile heap growth before redeploying.",
                ],
                security_audit=_audit(),
            )

    # 2. ImagePullBackOff / ErrImagePull
    for pod in pods:
        if pod.waiting_reason in ("ImagePullBackOff", "ErrImagePull") or "errimagepull" in corpus or "manifest unknown" in corpus:
            evidence.append(f"Pod {pod.name}: waiting_reason={pod.waiting_reason}")
            evidence.extend(sanitized_events[:2])
            return RCAReport(
                namespace=namespace,
                root_cause_category="ImagePullBackOff",
                confidence=0.96,
                summary=f"Pod '{pod.name}' cannot pull its container image due to an invalid image tag or missing registry credentials.",
                evidence=evidence,
                recommended_steps=[
                    f"Verify image tag and imagePullSecrets in Deployment spec for namespace '{namespace}'.",
                    "Confirm image digest exists in container registry and rollback to previous verified revision.",
                ],
                security_audit=_audit(),
            )

    # 3. CreateContainerConfigError (missing ConfigMap / Secret key)
    for pod in pods:
        if pod.waiting_reason == "CreateContainerConfigError" or "createcontainerconfigerror" in corpus:
            evidence.append(f"Pod {pod.name}: waiting_reason={pod.waiting_reason}")
            evidence.extend(sanitized_events[:2])
            return RCAReport(
                namespace=namespace,
                root_cause_category="CreateContainerConfigError",
                confidence=0.95,
                summary=f"Pod '{pod.name}' failed container startup due to a missing ConfigMap/Secret reference or key.",
                evidence=evidence,
                recommended_steps=[
                    f"Check envFrom / valueFrom references in Deployment manifest for '{pod.name}'.",
                    "Reconcile missing ConfigMap or external secret key via GitOps before restarting pods.",
                ],
                security_audit=_audit(),
            )

    # 4. InitContainerFailure
    for pod in pods:
        if pod.init_waiting_reason in ("CrashLoopBackOff", "Error") or "init:" in corpus or "initcontainer" in corpus:
            evidence.append(f"Pod {pod.name}: init_waiting_reason={pod.init_waiting_reason}")
            evidence.extend(sanitized_events[:2])
            return RCAReport(
                namespace=namespace,
                root_cause_category="InitContainerFailure",
                confidence=0.93,
                summary=f"Pod '{pod.name}' is blocked in initialization because an initContainer failed before the main container could start.",
                evidence=evidence,
                recommended_steps=[
                    f"Inspect initContainer logs: kubectl logs {pod.name} -n {namespace} --all-containers=true",
                    "Verify upstream dependency readiness (e.g., DB migration or bootstrap endpoint).",
                ],
                security_audit=_audit(),
            )

    # 5. ResourceQuotaExceeded
    if "exceeded quota" in corpus or "forbidden: exceeded quota" in corpus:
        evidence.extend(sanitized_events[:3])
        return RCAReport(
            namespace=namespace,
            root_cause_category="ResourceQuotaExceeded",
            confidence=0.96,
            summary=f"ReplicaSet/Deployment in namespace '{namespace}' cannot create pods because the namespace ResourceQuota is exhausted.",
            evidence=evidence,
            recommended_steps=[
                f"Review quota usage: kubectl describe resourcequota -n {namespace}",
                "Right-size pod CPU/memory requests or request a quota increase.",
            ],
            security_audit=_audit(),
        )

    # 6. FailedScheduling (PVC vs CPU/Memory)
    if "persistentvolumeclaim" in corpus and ("not found" in corpus or "unbound" in corpus or "failedscheduling" in corpus):
        evidence.extend(sanitized_events[:3])
        return RCAReport(
            namespace=namespace,
            root_cause_category="FailedScheduling-PVC",
            confidence=0.95,
            summary=f"Pod scheduling in '{namespace}' is blocked on an unbound or missing PersistentVolumeClaim.",
            evidence=evidence,
            recommended_steps=[
                f"Check PVC binding state and StorageClass: kubectl get pvc -n {namespace}",
                "Verify CSI provisioner health and matching accessModes / storageClassName.",
            ],
            security_audit=_audit(),
        )

    if "insufficient cpu" in corpus or "insufficient memory" in corpus or "failedscheduling" in corpus:
        evidence.extend(sanitized_events[:3])
        return RCAReport(
            namespace=namespace,
            root_cause_category="FailedScheduling-Resources",
            confidence=0.95,
            summary=f"Scheduler cannot place pending pods in '{namespace}' due to insufficient cluster CPU or memory capacity.",
            evidence=evidence,
            recommended_steps=[
                "Inspect node allocatable capacity and Cluster Autoscaler / Karpenter logs.",
                "Verify pod resource requests are not oversized for target node groups.",
            ],
            security_audit=_audit(),
        )

    # 7. Expired TLS Certificate
    if "certificate has expired" in corpus or "x509:" in corpus or "tls handshake" in corpus:
        evidence.extend(sanitized_events[:2])
        for pname, plog in sanitized_logs.items():
            if "x509" in plog.lower() or "expired" in plog.lower():
                evidence.append(f"Logs ({pname}): {plog.splitlines()[-1][:200]}")
        return RCAReport(
            namespace=namespace,
            root_cause_category="ExpiredTLSCertificate",
            confidence=0.94,
            summary=f"Workload communication in '{namespace}' is failing TLS validation due to an expired or invalid x509 certificate.",
            evidence=evidence,
            recommended_steps=[
                "Check cert-manager Certificate/Order status or rotate the expired TLS certificate.",
                "Restart affected workloads or trigger secret reload once renewed.",
            ],
            security_audit=_audit(),
        )

    # 8. CoreDNS / DNS resolution failure
    if "could not resolve" in corpus or "no such host" in corpus or "servfail" in corpus or "coredns" in corpus:
        evidence.extend(sanitized_events[:2])
        for pname, plog in sanitized_logs.items():
            evidence.append(f"Logs ({pname}): {plog.splitlines()[-1][:200]}")
        return RCAReport(
            namespace=namespace,
            root_cause_category="DNSResolutionFailure",
            confidence=0.92,
            summary=f"Service discovery in '{namespace}' is failing DNS lookups (CoreDNS timeout or NXDOMAIN/SERVFAIL).",
            evidence=evidence,
            recommended_steps=[
                "Check CoreDNS pods and kube-dns endpoints in kube-system.",
                "Verify Service name, namespace FQDN, and egress UDP/TCP port 53 NetworkPolicy rules.",
            ],
            security_audit=_audit(),
        )

    # 9. NetworkPolicy Drop / Connection Timeout
    if "networkpolicy" in corpus or "i/o timeout" in corpus or "connection timed out" in corpus:
        evidence.extend(sanitized_events[:2])
        for pname, plog in sanitized_logs.items():
            evidence.append(f"Logs ({pname}): {plog.splitlines()[-1][:200]}")
        return RCAReport(
            namespace=namespace,
            root_cause_category="NetworkPolicyDrop",
            confidence=0.90,
            summary=f"Traffic in '{namespace}' is timing out, consistent with a restrictive Kubernetes NetworkPolicy blocking ingress or egress.",
            evidence=evidence,
            recommended_steps=[
                f"Audit active NetworkPolicies: kubectl get networkpolicy -n {namespace}",
                "Verify podSelector and namespaceSelector labels allow required service-to-service ports.",
            ],
            security_audit=_audit(),
        )

    # 10. RBAC Forbidden
    if "forbidden" in corpus and ("cannot " in corpus or "user \"system:serviceaccount" in corpus):
        evidence.extend(sanitized_events[:2])
        for pname, plog in sanitized_logs.items():
            evidence.append(f"Logs ({pname}): {plog.splitlines()[-1][:200]}")
        return RCAReport(
            namespace=namespace,
            root_cause_category="RBACForbidden",
            confidence=0.95,
            summary=f"Workload ServiceAccount in '{namespace}' received HTTP 403 Forbidden from the Kubernetes API due to missing RBAC permissions.",
            evidence=evidence,
            recommended_steps=[
                f"Test effective permissions with kubectl auth can-i --as=system:serviceaccount:{namespace}:<sa> ...",
                "Grant minimum required Role/RoleBinding permissions via GitOps.",
            ],
            security_audit=_audit(),
        )

    # 11. Liveness Probe Kill Loop
    if "liveness probe failed" in corpus:
        evidence.extend(sanitized_events[:3])
        return RCAReport(
            namespace=namespace,
            root_cause_category="LivenessProbeKillLoop",
            confidence=0.94,
            summary=f"Kubelet is repeatedly killing and restarting containers in '{namespace}' due to failing liveness probes.",
            evidence=evidence,
            recommended_steps=[
                "Verify livenessProbe initialDelaySeconds, timeoutSeconds, and endpoint latency.",
                "Ensure liveness probes do not depend on external downstream databases.",
            ],
            security_audit=_audit(),
        )

    # 12. Readiness Probe Failure
    if "readiness probe failed" in corpus:
        evidence.extend(sanitized_events[:3])
        return RCAReport(
            namespace=namespace,
            root_cause_category="ReadinessProbeFailure",
            confidence=0.94,
            summary=f"Pods in '{namespace}' are running but removed from Service endpoints due to failing readiness probes.",
            evidence=evidence,
            recommended_steps=[
                f"Check readiness endpoint path/port and Service endpoints: kubectl get endpoints -n {namespace}",
                "Inspect application logs for failing downstream dependency checks.",
            ],
            security_audit=_audit(),
        )

    # 13. CrashLoopBackOff (Application crash)
    for pod in pods:
        if pod.waiting_reason == "CrashLoopBackOff" or pod.restarts >= 3:
            evidence.append(f"Pod {pod.name}: waiting_reason={pod.waiting_reason}, exit_code={pod.exit_code}, restarts={pod.restarts}")
            if pod.name in sanitized_logs:
                evidence.append(f"Previous log tail ({pod.name}): {sanitized_logs[pod.name].splitlines()[-1][:220]}")
            evidence.extend(sanitized_events[:2])
            return RCAReport(
                namespace=namespace,
                root_cause_category="CrashLoopBackOff",
                confidence=0.93,
                summary=f"Pod '{pod.name}' is in CrashLoopBackOff due to an unhandled application exception on startup.",
                evidence=evidence,
                recommended_steps=[
                    f"Inspect sanitized previous container logs and recent rollout revision in '{namespace}'.",
                    "Rollback the deployment if regression started after the latest release.",
                ],
                security_audit=_audit(),
            )

    if alerts:
        evidence.append(f"Active Prometheus alerts: {alerts}")

    return RCAReport(
        namespace=namespace,
        root_cause_category="HealthyOrUnknown",
        confidence=0.5,
        summary=f"No active failure signature detected in namespace '{namespace}'.",
        evidence=evidence or sanitized_events[:2],
        recommended_steps=["Continue monitoring metrics and events."],
        security_audit=_audit(),
    )
