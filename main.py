# main.py
import sys
import json
from core.k8s_scanner import scan_k8s
from core.aws_scanner import scan_aws
from core.gcp_scanner import scan_gcp
from core.cloudflare_scanner import scan_cloudflare
from core.azure_scanner import scan_azure
from models.finding import Finding, Severity 
from core.oracle_scanner import scan_oracle  
from core.alibaba_scanner import scan_alibaba 

def _scan_cross_cloud_risks(all_findings):
    aws_buckets = [f for f in all_findings if "S3/" in f.affected_resource]
    cf_workers = [f for f in all_findings if "Cloudflare/Worker" in f.affected_resource]
    for b in aws_buckets:
        for w in cf_workers:
            bucket_name = b.affected_resource.split("/")[-1]
            if bucket_name in w.description or bucket_name in w.affected_resource:
                yield Finding(
                    severity=Severity.CRITICAL,
                    title="Cadeia de risco multicloud",
                    description="Componente da AWS alimenta componente do Cloudflare — risco de propagação.",
                    affected_resource="CrossCloud/Chain",
                    recommendation="Revise a integração ponto a ponto."
                )

def main():
    print("🛡️  CopiloTsec - Copiloto de Segurança Autônomo")
    print("🔍 Varrendo ambientes multicloud...\n")

    simulate = "--simulate" in sys.argv

    all_findings = []
    all_findings.extend(scan_k8s(simulate=simulate))
    all_findings.extend(scan_aws())
    all_findings.extend(scan_gcp())
    all_findings.extend(scan_cloudflare())
    all_findings.extend(scan_azure())
    cross_findings = list(_scan_cross_cloud_risks(all_findings))
    all_findings.extend(cross_findings)

    if not all_findings:
        print("✅ Nenhum risco encontrado em nenhum provedor!")
        return

    for f in all_findings:
        print(f"[{f.severity.value.upper()}] {f.title}")
        print(f"   📌 Recurso: {f.affected_resource}")
        print(f"   💬 {f.description}")
        print(f"   💡 {f.recommendation}\n")

    with open("findings.json", "w", encoding="utf-8") as out:
        json.dump([f.to_dict() for f in all_findings], out, indent=2, ensure_ascii=False)

    print(f"✅ Varredura concluída! {len(all_findings)} risco(s) encontrado(s).")
    print("📄 Relatório salvo em: findings.json")

if __name__ == "__main__":
    main()