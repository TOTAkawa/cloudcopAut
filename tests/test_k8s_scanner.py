# tests/test_k8s_scanner.py
from core.k8s_scanner import scan_k8s

def test_k8s_scanner_returns_findings():
    findings = scan_k8s(simulate=True)
    assert len(findings) > 0
    assert any(f.title == "Pod rodando como root" for f in findings)
    assert any(f.severity.value == "critical" for f in findings)