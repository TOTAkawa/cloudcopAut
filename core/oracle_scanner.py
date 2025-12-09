# core/oracle_scanner.py
import oci
from models.finding import Finding, Severity
import os

def scan_oracle() -> list:
    findings = []

    # Verifica variáveis de configuração
    config_path = os.getenv('OCI_CONFIG_FILE', '~/.oci/config')
    config_section = os.getenv('OCI_CONFIG_PROFILE', 'DEFAULT')

    try:
        # Tenta carregar configuração
        config = oci.config.from_file(config_path, config_section)
        object_storage = oci.object_storage.ObjectStorageClient(config)
        identity = oci.identity.IdentityClient(config)

        # Obtém namespace e compartments
        namespace = object_storage.get_namespace().data
        compartments = identity.list_compartments(config["tenancy"]).data

        for compartment in compartments:
            if compartment.lifecycle_state != "ACTIVE":
                continue

            # Lista buckets
            try:
                buckets = object_storage.list_buckets(namespace, compartment.id).data
                for bucket in buckets:
                    # Verifica política de acesso
                    try:
                        policy = object_storage.get_bucket(namespace, bucket.name).data
                        if policy.public_access_type != "Nonsuch":
                            findings.append(Finding(
                                severity=Severity.CRITICAL,
                                title="Bucket Oracle Cloud público",
                                description=f"O bucket '{bucket.name}' permite acesso público.",
                                affected_resource=f"Oracle/OSS/{bucket.name}",
                                recommendation="Defina 'public_access_type' para 'Nonsuch'."
                            ))
                    except Exception:
                        pass
            except Exception:
                pass

    except oci.exceptions.ConfigFileNotFound:
        findings.append(Finding(
            severity=Severity.LOW,
            title="Arquivo de configuração OCI não encontrado",
            description="Configure ~/.oci/config ou defina OCI_CONFIG_FILE.",
            affected_resource="Oracle/Root",
            recommendation="Siga o guia de autenticação da Oracle Cloud."
        ))
    except Exception as e:
        findings.append(Finding(
            severity=Severity.LOW,
            title="Falha ao escanear Oracle Cloud",
            description=str(e),
            affected_resource="Oracle/General",
            recommendation="Verifique configuração e permissões."
        ))

    return findings