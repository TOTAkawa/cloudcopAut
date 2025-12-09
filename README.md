# CopiloTsec

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![Python](https://img.shields.io/badge/Python-3.8%2B-blue)](https://python.org)

> **Copiloto de Segurança Autônomo para Ambientes Multicloud**  
> Detecta riscos críticos em **Kubernetes, AWS, Azure, Google Cloud e Cloudflare** — antes que se tornem incidentes.

![CopiloTsec Dashboard](https://via.placeholder.com/800x400?text=Dashboard+Preview) <!-- Substitua por screenshot real depois -->

---

## 🌟 Recursos

- **Detecção profunda de riscos**: buckets públicos, RBAC excessivo, chains de ataque, configurações inseguras
- **Suporte a 5 provedores**: Kubernetes, AWS, Azure, GCP, Cloudflare
- **Análise de logs**: CloudTrail, Azure Activity Logs, GCP Audit Logs
- **Modo simulado**: teste sem credenciais reais
- **Dashboard interativa**: visualização em tempo real com Streamlit
- **Relatórios profissionais**: JSON, HTML e terminal
- **CLI instalável**: comando global `copilotsec`

---

## 🚀 Instalação

### Opção 1: Instalação direta (recomendado)

⚠️ Oracle Cloud: Requer conta paga (cartão de crédito obrigatório para trial). O CopiloTsec detecta automaticamente quando as credenciais não estão configuradas

```bash
pip install copilotsec