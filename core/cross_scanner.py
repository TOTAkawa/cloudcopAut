from models.finding import Finding, Severity

# Detecta: "Lambda da AWS escreve em bucket que é lido por Worker do Cloudflare"
def scan_cross_cloud_risks(findings_from_all):
    aws_buckets = [f for f in findings_from_all if "S3/" in f.affected_resource]
    cf_workers = [f for f in findings_from_all if "Cloudflare/Worker" in f.affected_resource]
    
    # Lógica de correlação (ex: mesmo nome de bucket)
    for b in aws_buckets:
        for w in cf_workers:
            if b.affected_resource.split("/")[-1] in w.description:
                yield Finding(
                    severity=Severity.CRITICAL,
                    title="Cadeia de risco multicloud",
                    description="Componente da AWS alimenta componente do Cloudflare — risco de propagação.",
                    affected_resource="CrossCloud/Chain",
                    recommendation="Revise a integração ponto a ponto."
                )