# generate_report.py
import json
import os
from datetime import datetime

def generate_html_report():
    # Carrega findings.json
    try:
        with open("findings.json", "r", encoding="utf-8") as f:
            findings = json.load(f)
    except FileNotFoundError:
        print("❌ Arquivo 'findings.json' não encontrado. Execute 'python main.py --simulate' primeiro.")
        return

    # Contagem por severidade
    sev_count = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev_count[f["severity"]] += 1

    # Gera HTML
    html = f"""
    <!DOCTYPE html>
    <html lang="pt-BR">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Relatório de Segurança - CopiloTsec</title>
        <style>
            body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 40px; background: #f9f9f9; }}
            .header {{ text-align: center; margin-bottom: 30px; }}
            .metrics {{ display: flex; justify-content: space-around; margin: 30px 0; }}
            .metric {{ text-align: center; padding: 15px; border-radius: 8px; color: white; width: 150px; }}
            .critical {{ background: #d32f2f; }}
            .high {{ background: #ed6c02; }}
            .medium {{ background: #ed9c02; }}
            .low {{ background: #2e7d32; }}
            .finding {{ background: white; border-radius: 8px; padding: 15px; margin: 15px 0; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
            .title {{ font-weight: bold; margin-bottom: 8px; }}
            .critical-title {{ color: #d32f2f; }}
            .high-title {{ color: #ed6c02; }}
            .medium-title {{ color: #ed9c02; }}
            .low-title {{ color: #2e7d32; }}
            .resource {{ font-family: monospace; background: #eee; padding: 4px 8px; border-radius: 4px; }}
        </style>
    </head>
    <body>
        <div class="header">
            <h1>🛡️ Relatório de Segurança - CopiloTsec</h1>
            <p>Gerado em: {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}</p>
        </div>

        <div class="metrics">
            <div class="metric critical">Crítico<br>{sev_count['critical']}</div>
            <div class="metric high">Alto<br>{sev_count['high']}</div>
            <div class="metric medium">Médio<br>{sev_count['medium']}</div>
            <div class="metric low">Baixo<br>{sev_count['low']}</div>
        </div>

        <h2>Riscos Encontrados ({len(findings)})</h2>
    """

    for f in findings:
        severity_class = f["severity"]
        title_class = f"{severity_class}-title"
        html += f"""
        <div class="finding">
            <div class="title {title_class}">[{f['severity'].upper()}] {f['title']}</div>
            <p><strong>Recurso afetado:</strong> <span class="resource">{f['affected_resource']}</span></p>
            <p><strong>Descrição:</strong> {f['description']}</p>
            <p><strong>Recomendação:</strong> {f['recommendation']}</p>
        </div>
        """

    html += """
    </body>
    </html>
    """

    # Salva
    with open("report.html", "w", encoding="utf-8") as f:
        f.write(html)

    print("✅ Relatório HTML gerado: report.html")
    print("📁 Abra 'report.html' no seu navegador!")

if __name__ == "__main__":
    generate_html_report()