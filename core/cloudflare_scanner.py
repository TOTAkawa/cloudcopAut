# core/cloudflare_scanner.py
import os
from models.finding import Finding, Severity

try:
    import CloudFlare  # type: ignore
    CLOUDFLARE_AVAILABLE = True
except ImportError:
    CLOUDFLARE_AVAILABLE = False

def scan_cloudflare() -> list:
    findings = []

    if not CLOUDFLARE_AVAILABLE:
        return [Finding(
            severity=Severity.LOW,
            title="Biblioteca Cloudflare não instalada",
            description="Execute: pip install cloudflare",
            affected_resource="Cloudflare/Scanner",
            recommendation="Instale o pacote 'cloudflare' para escanear."
        )]

    email = os.getenv('CLOUDFLARE_EMAIL')
    key = os.getenv('CLOUDFLARE_API_KEY')
    token = os.getenv('CLOUDFLARE_API_TOKEN')

    if not (token or (email and key)):
        return [Finding(
            severity=Severity.LOW,
            title="Credenciais Cloudflare não configuradas",
            description="Defina CLOUDFLARE_API_TOKEN ou CLOUDFLARE_EMAIL + CLOUDFLARE_API_KEY.",
            affected_resource="Cloudflare/Root",
            recommendation="Use variáveis de ambiente para autenticar."
        )]

    try:
        if token:
            cf = CloudFlare.CloudFlare(token=token)
        else:
            cf = CloudFlare.CloudFlare(email=email, key=key)

        zones = cf.zones.get()

        for zone in zones:
            zone_id = zone['id']
            zone_name = zone['name']

            # SSL/TLS
            ssl_result = cf.zones.settings.ssl.get(zone_id)
            if ssl_result['value'] in ['off', 'flexible']:
                findings.append(Finding(
                    severity=Severity.HIGH,
                    title="SSL/TLS inseguro na zona",
                    description=f"A zona {zone_name} usa SSL = {ssl_result['value']}.",
                    affected_resource=f"Cloudflare/Zone/{zone_name}",
                    recommendation="Defina SSL/TLS para 'Full (strict)'."
                ))

            # Security Level
            sec_result = cf.zones.settings.security_level.get(zone_id)
            if sec_result['value'] == 'essentially_off':
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title="Nível de segurança muito baixo",
                    description="Proteção contra bots e ameaças está desativada.",
                    affected_resource=f"Cloudflare/Zone/{zone_name}",
                    recommendation="Defina nível de segurança para 'Medium' ou superior."
                ))

            # WAF
            try:
                waf_packages = cf.zones.firewall.waf.packages.get(zone_id)
                if not any(pkg['status'] == 'active' for pkg in waf_packages):
                    findings.append(Finding(
                        severity=Severity.MEDIUM,
                        title="WAF desativado na zona",
                        description="Nenhum pacote de regras do Web Application Firewall está ativo.",
                        affected_resource=f"Cloudflare/Zone/{zone_name}",
                        recommendation="Ative o WAF para proteger contra ataques comuns."
                    ))
            except Exception:
                pass

            # Firewall Rules
            try:
                firewall_rules = cf.zones.firewall.rules.get(zone_id)
                if not firewall_rules:
                    findings.append(Finding(
                        severity=Severity.MEDIUM,
                        title="Nenhuma regra de firewall definida",
                        description=f"A zona {zone_name} não tem regras de firewall ativas.",
                        affected_resource=f"Cloudflare/Zone/{zone_name}",
                        recommendation="Crie regras para bloquear ameaças comuns."
                    ))
            except Exception:
                pass

            # Rate Limiting
            try:
                rate_limits = cf.zones.ratelimit.get(zone_id)
                if not rate_limits:
                    findings.append(Finding(
                        severity=Severity.MEDIUM,
                        title="Rate Limiting desativado",
                        description=f"A zona {zone_name} não tem limitação de taxa configurada.",
                        affected_resource=f"Cloudflare/Zone/{zone_name}",
                        recommendation="Ative Rate Limiting para prevenir DDoS e bruteforce."
                    ))
            except Exception:
                pass

            # Workers e KV
            try:
                workers = cf.zones.workers.routes.get(zone_id)
                if workers:
                    for worker in workers:
                        # Nota: detecção profunda de KV requer mais endpoints
                        findings.append(Finding(
                            severity=Severity.HIGH,
                            title="Worker detectado (verifique bindings)",
                            description=f"A zona tem Worker roteado. Valide acesso a KVs.",
                            affected_resource=f"Cloudflare/Worker/{worker.get('script', 'unknown')}",
                            recommendation="Audite bindings do Worker para KVs sensíveis."
                        ))
            except Exception:
                pass

    except Exception as e:
        findings.append(Finding(
            severity=Severity.LOW,
            title="Falha ao escanear Cloudflare",
            description=str(e),
            affected_resource="Cloudflare/API",
            recommendation="Verifique credenciais e permissões."
        ))

    return findings