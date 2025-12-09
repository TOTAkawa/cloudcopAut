# dashboard.py
import streamlit as st
import json
from models.finding import Severity

# Título
st.set_page_config(page_title="CopiloTsec Dashboard", layout="wide")
st.title("🛡️ CopiloTsec - Copiloto de Segurança Autônomo")
st.write("Dashboard de riscos de segurança em ambientes multicloud")

# Carrega findings.json
try:
    with open("findings.json", "r", encoding="utf-8") as f:
        findings = json.load(f)
    st.success(f"✅ {len(findings)} risco(s) carregado(s) com sucesso!")
except FileNotFoundError:
    st.warning("⚠️ Arquivo 'findings.json' não encontrado. Execute `python main.py --simulate` primeiro.")
    st.stop()
except Exception as e:
    st.error(f"❌ Erro ao carregar: {e}")
    st.stop()

# Contadores por severidade
sev_count = {sev.value: 0 for sev in Severity}
for f in findings:
    sev_count[f["severity"]] += 1

# Mostra métricas
col1, col2, col3, col4 = st.columns(4)
col1.metric("🔴 Crítico", sev_count["critical"])
col2.metric("🟠 Alto", sev_count["high"])
col3.metric("🟡 Médio", sev_count["medium"])
col4.metric("🟢 Baixo", sev_count["low"])

# Filtrar por severidade
st.subheader("🔍 Riscos Encontrados")
severity_filter = st.multiselect(
    "Filtrar por severidade",
    options=["critical", "high", "medium", "low"],
    default=["critical", "high"]
)

# Mapeamento de cores
color_map = {
    "critical": "#ff4b4b",
    "high": "#ff8c42",
    "medium": "#ffcc00",
    "low": "#4bffb0"
}

# Mostra achados
for f in findings:
    if f["severity"] in severity_filter:
        with st.expander(f"[{f['severity'].upper()}] {f['title']}", expanded=False):
            st.markdown(f"**Recurso afetado:** `{f['affected_resource']}`")
            st.markdown(f"**Descrição:** {f['description']}")
            st.markdown(f"**Recomendação:** {f['recommendation']}")

# Botão para atualizar
if st.button("🔄 Recarregar Relatório"):
    st.experimental_rerun()