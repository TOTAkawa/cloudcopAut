# core/alibaba_scanner.py
from aliyunsdkcore.client import AcsClient
from aliyunsdkcore.acs_exception.exceptions import ClientException, ServerException
import oss2
from models.finding import Finding, Severity
import os

def scan_alibaba() -> list:
    findings = []

    # Obtém credenciais
    access_key = os.getenv('ALIBABA_CLOUD_ACCESS_KEY_ID')
    secret_key = os.getenv('ALIBABA_CLOUD_ACCESS_KEY_SECRET')
    region = os.getenv('ALIBABA_CLOUD_REGION_ID', 'cn-hangzhou')

    if not (access_key and secret_key):
        return [Finding(
            severity=Severity.LOW,
            title="Credenciais Alibaba Cloud não configuradas",
            description="Defina ALIBABA_CLOUD_ACCESS_KEY_ID e ALIBABA_CLOUD_ACCESS_KEY_SECRET.",
            affected_resource="Alibaba/Root",
            recommendation="Use variáveis de ambiente para autenticar."
        )]

    try:
        # Cliente para OSS (Object Storage)
        auth = oss2.Auth(access_key, secret_key)
        service = oss2.Service(auth, f'https://oss-{region}.aliyuncs.com')
        buckets = []
        for b in oss2.BucketIterator(service):
            buckets.append(b.name)

        for bucket_name in buckets:
            bucket = oss2.Bucket(auth, f'https://oss-{region}.aliyuncs.com', bucket_name)
            # Verifica ACL do bucket
            try:
                acl = bucket.get_bucket_acl().acl
                if acl == oss2.BUCKET_ACL_PUBLIC_READ or acl == oss2.BUCKET_ACL_PUBLIC_READ_WRITE:
                    findings.append(Finding(
                        severity=Severity.CRITICAL,
                        title="Bucket OSS público",
                        description=f"O bucket '{bucket_name}' permite acesso público.",
                        affected_resource=f"Alibaba/OSS/{bucket_name}",
                        recommendation="Defina ACL para 'private'."
                    ))
            except Exception:
                pass

        # Security Groups (ECS)
        client = AcsClient(access_key, secret_key, region)
        # ... (implementação simplificada para MVP)
        # Em produção, use aliyunsdkecs para listar security groups

    except (ClientException, ServerException) as e:
        findings.append(Finding(
            severity=Severity.LOW,
            title="Falha ao escanear Alibaba Cloud",
            description=str(e),
            affected_resource="Alibaba/General",
            recommendation="Verifique credenciais e permissões."
        ))
    except Exception as e:
        findings.append(Finding(
            severity=Severity.LOW,
            title="Erro desconhecido no Alibaba Cloud",
            description=str(e),
            affected_resource="Alibaba/General",
            recommendation="Verifique configuração."
        ))

    return findings