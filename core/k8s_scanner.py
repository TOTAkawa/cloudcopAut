# core/k8s_scanner.py
from kubernetes import client, config
from models.finding import Finding, Severity
import os

def scan_k8s(simulate=False) -> list:
    if simulate:
        return _simulate_k8s_scan()
    
    findings = []
    try:
        config.load_kube_config()
    except Exception:
        try:
            config.load_incluster_config()
        except Exception:
            return [Finding(
                severity=Severity.LOW,
                title="Kubernetes não acessível",
                description="Nenhum kubeconfig encontrado e não está em cluster.",
                affected_resource="K8s/Cluster",
                recommendation="Configure ~/.kube/config ou execute dentro de um pod."
            )]
    
    v1 = client.CoreV1Api()
    network_client = client.NetworkingV1Api()
    rbac_client = client.RbacAuthorizationV1Api()

    pods = v1.list_pod_for_all_namespaces(watch=False)
    findings.extend(_analyze_pods(pods))

    # NetworkPolicy por namespace
    namespaces = v1.list_namespace()
    for ns in namespaces.items:
        ns_name = ns.metadata.name
        try:
            policies = network_client.list_namespaced_network_policy(ns_name)
            if not policies.items:
                findings.append(Finding(
                    severity=Severity.HIGH,
                    title="NetworkPolicy ausente no namespace",
                    description=f"O namespace '{ns_name}' não tem nenhuma NetworkPolicy definida.",
                    affected_resource=f"K8s/Namespace/{ns_name}",
                    recommendation="Defina NetworkPolicies para restringir tráfego."
                ))
        except Exception:
            pass

    # ClusterRoles permissivos
    cluster_roles = rbac_client.list_cluster_role().items
    for cr in cluster_roles:
        if not cr.rules:
            continue
        for rule in cr.rules:
            resources = rule.resources or []
            verbs = rule.verbs or []
            if "*" in resources and ("*" in verbs or "delete" in verbs or "create" in verbs):
                findings.append(Finding(
                    severity=Severity.CRITICAL,
                    title="ClusterRole com permissões excessivas",
                    description=f"O ClusterRole '{cr.metadata.name}' permite ações críticas em todos os recursos.",
                    affected_resource=f"K8s/ClusterRole/{cr.metadata.name}",
                    recommendation="Substitua '*' por recursos específicos."
                ))

    # RoleBindings cross-namespace
    role_bindings = rbac_client.list_cluster_role_binding().items
    for rb in role_bindings:
        if not rb.subjects or not rb.role_ref or rb.role_ref.name != "view":
            continue
        for subj in rb.subjects:
            if subj.namespace and subj.namespace != "default":
                findings.append(Finding(
                    severity=Severity.HIGH,
                    title="RoleBinding cross-namespace permissivo",
                    description=f"O binding '{rb.metadata.name}' concede acesso a secrets em outro namespace.",
                    affected_resource=f"K8s/ClusterRoleBinding/{rb.metadata.name}",
                    recommendation="Evite ClusterRoleBindings com subjects em namespaces diferentes."
                ))

    return findings

def _analyze_pods(pods) -> list:
    findings = []
    for pod in pods.items:
        pod_name = pod.metadata.name
        namespace = pod.metadata.namespace
        containers = pod.spec.containers

        for container in containers:
            if not container.security_context or not container.security_context.run_as_non_root:
                findings.append(Finding(
                    severity=Severity.HIGH,
                    title="Pod rodando como root",
                    description="O container não especifica 'runAsNonRoot: true'.",
                    affected_resource=f"Pod/{namespace}/{pod_name}",
                    recommendation="Adicione 'securityContext.runAsNonRoot: true'."
                ))
            if ":latest" in (container.image or ""):
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title="Imagem com tag 'latest'",
                    description="Uso de 'latest' reduz rastreabilidade.",
                    affected_resource=f"Pod/{namespace}/{pod_name}",
                    recommendation="Use tags específicas (ex: nginx:1.25)."
                ))
            if container.security_context and getattr(container.security_context, 'privileged', False):
                findings.append(Finding(
                    severity=Severity.CRITICAL,
                    title="Container privilegiado",
                    description="O container tem 'privileged: true', o que concede acesso total ao host.",
                    affected_resource=f"Pod/{namespace}/{pod_name}",
                    recommendation="Remova 'privileged: true' e use capabilities mínimas."
                ))

        # ServiceAccount token automount
        if pod.spec.automount_service_account_token is not False:
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="ServiceAccount token montado automaticamente",
                description="O pod tem acesso ao token da ServiceAccount, aumentando a superfície de ataque.",
                affected_resource=f"Pod/{namespace}/{pod_name}",
                recommendation="Defina 'automountServiceAccountToken: false' no manifesto."
            ))

        # Projected volumes com tokens
        if pod.spec.volumes:
            for vol in pod.spec.volumes:
                if hasattr(vol, 'projected') and vol.projected:
                    for source in (vol.projected.sources or []):
                        if hasattr(source, 'service_account_token') and source.service_account_token:
                            findings.append(Finding(
                                severity=Severity.CRITICAL,
                                title="Pod com acesso direto a ServiceAccount tokens",
                                description="O pod monta tokens de ServiceAccount via projected volume.",
                                affected_resource=f"Pod/{namespace}/{pod_name}",
                                recommendation="Evite projected volumes com serviceAccountToken."
                            ))

    return findings

def _simulate_k8s_scan() -> list:
    return [
        Finding(
            severity=Severity.HIGH,
            title="Pod rodando como root",
            description="O container não especifica 'runAsNonRoot: true'.",
            affected_resource="Pod/default/web-server",
            recommendation="Adicione 'securityContext.runAsNonRoot: true'."
        ),
        Finding(
            severity=Severity.CRITICAL,
            title="Secret hardcoded em manifest",
            description="O secret 'db-password' está exposto no YAML do deployment.",
            affected_resource="Pod/default/db-client",
            recommendation="Use secrets gerenciados ou vault."
        ),
        Finding(
            severity=Severity.CRITICAL,
            title="Container privilegiado",
            description="O container tem 'privileged: true'.",
            affected_resource="Pod/monitoring/node-exporter",
            recommendation="Remova 'privileged: true'."
        ),
        Finding(
            severity=Severity.HIGH,
            title="NetworkPolicy ausente no namespace",
            description="O namespace 'default' não tem nenhuma NetworkPolicy.",
            affected_resource="K8s/Namespace/default",
            recommendation="Defina NetworkPolicies."
        ),
        Finding(
            severity=Severity.CRITICAL,
            title="ClusterRole com permissões excessivas",
            description="O ClusterRole 'admin-full' permite *:*.",
            affected_resource="K8s/ClusterRole/admin-full",
            recommendation="Restrinja recursos e verbos."
        )
    ]