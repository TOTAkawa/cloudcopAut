# core/gcp_scanner.py
from google.cloud import storage, secretmanager, bigquery
from google.cloud import compute_v1
from google.auth import default
from google.auth.exceptions import DefaultCredentialsError
from google.api_core import exceptions
from models.finding import Finding, Severity

def scan_gcp() -> list:
    findings = []

    try:
        credentials, project_id = default()
        client = storage.Client(credentials=credentials, project=project_id)

        # Storage (buckets)
        buckets = list(client.list_buckets())
        for bucket in buckets:
            try:
                policy = bucket.get_iam_policy(requested_policy_version=3)
                for binding in policy.bindings:
                    members = binding.get('members', [])
                    if 'allUsers' in members or 'allAuthenticatedUsers' in members:
                        findings.append(Finding(
                            severity=Severity.CRITICAL,
                            title="Bucket GCS acessível publicamente",
                            description=f"O bucket permite acesso via {binding['role']} para {', '.join(members)}.",
                            affected_resource=f"GCS/{bucket.name}",
                            recommendation="Remova allUsers/allAuthenticatedUsers das IAM bindings."
                        ))
            except exceptions.Forbidden:
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title="Sem permissão para ler IAM do bucket",
                    description=f"Não foi possível verificar políticas de {bucket.name}.",
                    affected_resource=f"GCS/{bucket.name}",
                    recommendation="Verifique permissões do service account."
                ))

        # BigQuery
        bq_client = bigquery.Client(credentials=credentials, project=project_id)
        datasets = list(bq_client.list_datasets())
        for ds in datasets:
            try:
                dataset = bq_client.get_dataset(ds.dataset_id)
                for entry in (dataset.access_entries or []):
                    if entry.entity_id == 'allUsers':
                        findings.append(Finding(
                            severity=Severity.CRITICAL,
                            title="Dataset BigQuery público",
                            description=f"O dataset '{ds.dataset_id}' permite acesso a todos os usuários.",
                            affected_resource=f"BigQuery/{ds.dataset_id}",
                            recommendation="Remova 'allUsers' das permissões do dataset."
                        ))
            except Exception:
                pass

        # Secret Manager
        sm_client = secretmanager.SecretManagerServiceClient()
        parent = f"projects/{project_id}"
        try:
            for secret in sm_client.list_secrets(request={"parent": parent}):
                try:
                    policy = sm_client.get_iam_policy(request={"resource": secret.name})
                    for binding in policy.bindings:
                        if "roles/secretmanager.secretAccessor" in binding.role:
                            for member in (binding.members or []):
                                if member.startswith("domain:"):
                                    findings.append(Finding(
                                        severity=Severity.HIGH,
                                        title="Secret com acesso baseado em domínio",
                                        description="O secret permite acesso a todo um domínio — difícil de rastrear.",
                                        affected_resource=f"SecretManager/{secret.name.split('/')[-1]}",
                                        recommendation="Use service accounts específicas em vez de domínios."
                                    ))
                except Exception:
                    pass
        except Exception:
            pass

        # Compute Engine
        instance_client = compute_v1.InstancesClient()
        zones_client = compute_v1.ZonesClient()
        zones = zones_client.list(project=project_id)
        for zone in zones:
            try:
                instances = instance_client.list(project=project_id, zone=zone.name)
                for instance in instances:
                    if instance.service_accounts:
                        for sa in instance.service_accounts:
                            if 'https://www.googleapis.com/auth/cloud-platform' in (sa.scopes or []):
                                findings.append(Finding(
                                    severity=Severity.HIGH,
                                    title="VM com escopo cloud-platform",
                                    description=f"A VM '{instance.name}' tem acesso total ao GCP.",
                                    affected_resource=f"GCE/{instance.name}",
                                    recommendation="Use escopos mínimos e Workload Identity."
                                ))
            except Exception:
                continue

    except DefaultCredentialsError:
        findings.append(Finding(
            severity=Severity.LOW,
            title="Credenciais GCP não encontradas",
            description="Não foi possível autenticar no Google Cloud.",
            affected_resource="GCP/Root",
            recommendation="Execute 'gcloud auth application-default login' ou defina GOOGLE_APPLICATION_CREDENTIALS."
        ))
    except Exception as e:
        findings.append(Finding(
            severity=Severity.LOW,
            title="Falha ao escanear GCP",
            description=str(e),
            affected_resource="GCP/General",
            recommendation="Verifique permissões e configuração."
        ))

    return findings