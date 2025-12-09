# setup.py
from setuptools import setup, find_packages
import os

# Lê requirements.txt
requirements = []
if os.path.exists("requirements.txt"):
    with open("requirements.txt", encoding="utf-8") as f:
        requirements = [line.strip() for line in f if line.strip() and not line.startswith("#")]

setup(
    name="copilotsec",
    version="0.1.0",
    description="Copiloto de Segurança Autônomo para Multicloud",
    packages=find_packages(),
    install_requires=requirements,
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "copilotsec=copilotsec.cli:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
)