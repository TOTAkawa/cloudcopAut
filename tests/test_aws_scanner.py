# tests/test_aws_scanner.py
from core.aws_scanner import scan_aws

def test_aws_scanner_handles_missing_credentials():
    findings = scan_aws()
    # Deve retornar aviso de credenciais ausentes
    assert any("Credenciais AWS não configuradas" in f.title for f in findings)