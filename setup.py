from setuptools import setup, find_packages

setup(
    name="specter-recon",
    version="1.0.0",
    description="Advanced Reconnaissance Intelligence Framework",
    author="SPECTER",
    python_requires=">=3.11",
    packages=find_packages(),
    install_requires=[
        "rich>=13.0.0",
        "requests>=2.31.0",
        "networkx>=3.0",
        "pyyaml>=6.0",
        "dnspython>=2.4.0",
        "beautifulsoup4>=4.12.0",
        "anthropic>=0.20.0",
    ],
    entry_points={
        "console_scripts": [
            "specter=specter:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "Operating System :: POSIX :: Linux",
        "Topic :: Security",
    ],
)
