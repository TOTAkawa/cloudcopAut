# tests/conftest.py
import pytest
import os

# Simula modo de teste
@pytest.fixture(autouse=True)
def set_test_env():
    os.environ["SIMULATE_K8S"] = "1"
    yield
    os.environ.pop("SIMULATE_K8S", None)