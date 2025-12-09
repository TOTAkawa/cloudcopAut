# core/log_analyzer.py
from azure.identity import DefaultAzureCredential
import boto3
from azure.mgmt.monitor import MonitorManagementClient
from google.cloud import logging_v2
import os
from models.finding import Finding, Severity

def analyze_logs() -> list:
    findings = []
    findings.extend(_analyze_aws_logs())
    findings.extend(_analyze_azure_logs())
    findings.extend(_analyze_gcp_logs())
    # Cloudflare e K8s requerem configuração adicional; omitidos para MVP
    return findings

def _analyze_aws_logs():
    findings = []
    try:
        # Assume CloudTrail está habilitado e logs em S3 ou CloudWatch
        client = boto3.client('cloudtrail')
        trails = client.describe_trails()['trailList']
        for trail in trails:
            if not trail.get('IsMultiRegionTrail'):
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title="CloudTrail não é multi-região",
                    description=f"O trail '{trail['Name']}' não monitora todas as regiões.",
                    affected_resource=f"AWS/CloudTrail/{trail['Name']}",
                    recommendation="Ative 'IsMultiRegionTrail' para cobertura completa."
                ))
            if not trail.get('LogFileValidationEnabled'):
                findings.append(Finding(
                    severity=Severity.HIGH,
                    title="Validação de log do CloudTrail desativada",
                    description="Logs podem ser modificados sem detecção.",
                    affected_resource=f"AWS/CloudTrail/{trail['Name']}",
                    recommendation="Ative 'LogFileValidationEnabled'."
                ))
    except Exception as e:
        if "AccessDenied" in str(e):
            findings.append(Finding(
                severity=Severity.LOW,
                title="Sem permissão para CloudTrail",
                description="Não foi possível analisar logs da AWS.",
                affected_resource="AWS/CloudTrail",
                recommendation="Atribua permissões cloudtrail:DescribeTrails."
            ))
    return findings

def _analyze_azure_logs():
    findings = []
    try:
        sub_id = os.getenv('AZURE_SUBSCRIPTION_ID')
        cred = DefaultAzureCredential()
        client = MonitorManagementClient(cred, sub_id)
        # Verifica se há alertas de segurança
        alerts = client.activity_log_alerts.list_by_subscription()
        if not list(alerts):
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Nenhum alerta de log de atividade configurado",
                description="Sem monitoramento proativo de atividades suspeitas.",
                affected_resource="Azure/Monitor",
                recommendation="Crie alertas para operações críticas (ex: delete, create)."
            ))
    except Exception as e:
        if "Authentication" in str(e):
            pass  # já tratado no scanner principal
    return findings

def _analyze_gcp_logs():
    findings = []
    try:
        client = logging_v2.Client()
        sinks = list(client.list_sinks())
        if not sinks:
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Nenhum sink de log configurado",
                description="Logs de auditoria não estão sendo exportados.",
                affected_resource="GCP/Logging",
                recommendation="Crie um sink para exportar Audit Logs."
            ))
    except Exception as e:
        if "Permission" in str(e):
            findings.append(Finding(
                severity=Severity.LOW,
                title="Sem permissão para Logs Viewer",
                description="Não foi possível analisar logs do GCP.",
                affected_resource="GCP/Logging",
                recommendation="Atribua a função 'Logs Viewer'."
            ))
    return findings