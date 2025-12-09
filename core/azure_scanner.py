# core/azure_scanner.py
from azure.identity import DefaultAzureCredential
from azure.mgmt.storage import StorageManagementClient
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.keyvault import KeyVaultManagementClient
from azure.mgmt.compute import ComputeManagementClient
from azure.core.exceptions import HttpResponseError
from models.finding import Finding, Severity
import os

def scan_azure() -> list:
    findings = []

    try:
        credential = DefaultAzureCredential()
        subscription_id = os.getenv('AZURE_SUBSCRIPTION_ID')
        if not subscription_id:
            findings.append(Finding(
                severity=Severity.LOW,
                title="AZURE_SUBSCRIPTION_ID não definido",
                description="Defina a variável de ambiente AZURE_SUBSCRIPTION_ID.",
                affected_resource="Azure/Root",
                recommendation="Execute: $env:AZURE_SUBSCRIPTION_ID='sua-subscription-id'"
            ))
            return findings

        # Storage Accounts
        storage_client = StorageManagementClient(credential, subscription_id)
        storage_accounts = storage_client.storage_accounts.list()
        for sa in storage_accounts:
            if sa.network_rule_set:
                if sa.network_rule_set.default_action and sa.network_rule_set.default_action.lower() == "allow":
                    findings.append(Finding(
                        severity=Severity.CRITICAL,
                        title="Storage Account com acesso público",
                        description=f"O Storage Account '{sa.name}' permite acesso de qualquer rede.",
                        affected_resource=f"Azure/StorageAccount/{sa.name}",
                        recommendation="Defina 'default_action' para 'Deny'."
                    ))
            else:
                findings.append(Finding(
                    severity=Severity.CRITICAL,
                    title="Storage Account sem regras de rede",
                    description=f"O Storage Account '{sa.name}' não tem regras de rede configuradas.",
                    affected_resource=f"Azure/StorageAccount/{sa.name}",
                    recommendation="Configure regras de rede para restringir acesso."
                ))

        # NSGs
        network_client = NetworkManagementClient(credential, subscription_id)
        nsgs = network_client.network_security_groups.list_all()
        for nsg in nsgs:
            for rule in nsg.security_rules:
                if (rule.direction and rule.direction.lower() == "inbound" and
                    rule.source_address_prefix in ["*", "0.0.0.0", "0.0.0.0/0", "<nw>/0"]):
                    findings.append(Finding(
                        severity=Severity.HIGH,
                        title="NSG com regra de entrada aberta",
                        description=f"A regra '{rule.name}' no NSG '{nsg.name}' permite tráfego de qualquer IP.",
                        affected_resource=f"Azure/NSG/{nsg.name}",
                        recommendation="Restrinja source_address_prefix."
                    ))

        # Key Vaults
        kv_client = KeyVaultManagementClient(credential, subscription_id)
        vaults = kv_client.vaults.list()
        for vault in vaults:
            if vault.properties and vault.properties.enable_rbac_authorization == False:
                findings.append(Finding(
                    severity=Severity.HIGH,
                    title="Key Vault usando ACL em vez de RBAC",
                    description="O Key Vault usa política de acesso legada — mais difícil de auditar.",
                    affected_resource=f"Azure/KeyVault/{vault.name}",
                    recommendation="Migre para RBAC com Azure AD Managed Identities."
                ))
            if vault.properties and vault.properties.network_acls:
                if vault.properties.network_acls.default_action == "Allow":
                    findings.append(Finding(
                        severity=Severity.CRITICAL,
                        title="Key Vault com acesso público",
                        description=f"O Key Vault '{vault.name}' permite acesso de qualquer rede.",
                        affected_resource=f"Azure/KeyVault/{vault.name}",
                        recommendation="Defina 'default_action' para 'Deny'."
                    ))

        # VMs
        compute_client = ComputeManagementClient(credential, subscription_id)
        vms = compute_client.virtual_machines.list_all()
        for vm in vms:
            try:
                disk = compute_client.disks.get(vm.location, vm.storage_profile.os_disk.name)
                if not getattr(disk.encryption, 'type', None):
                    findings.append(Finding(
                        severity=Severity.HIGH,
                        title="VM sem criptografia de disco",
                        description=f"A VM '{vm.name}' não tem criptografia ativada.",
                        affected_resource=f"Azure/VM/{vm.name}",
                        recommendation="Ative Azure Disk Encryption."
                    ))
            except Exception:
                pass

    except Exception as e:
        if "Credential" in str(e) or "Authentication" in str(e):
            findings.append(Finding(
                severity=Severity.LOW,
                title="Credenciais Azure não configuradas",
                description="Não foi possível autenticar no Microsoft Azure.",
                affected_resource="Azure/Root",
                recommendation="Execute 'az login' ou defina variáveis de ambiente."
            ))
        else:
            findings.append(Finding(
                severity=Severity.LOW,
                title="Falha ao escanear Azure",
                description=str(e),
                affected_resource="Azure/General",
                recommendation="Verifique credenciais e AZURE_SUBSCRIPTION_ID."
            ))

    return findings