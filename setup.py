import os
from setuptools import setup, find_packages
from setuptools_rust import RustExtension

# Get the project version from the Rust crate to ensure they are always in sync.
cargo_toml_path = os.path.join(os.path.dirname(__file__), "src/pyspector/_rust_core/Cargo.toml")
with open(cargo_toml_path, "r") as f:
    for line in f:
        if line.startswith("version ="):
            version = line.strip().split("=")[1].strip().strip('"')
            break
    else:
        raise RuntimeError("Could not find version in Cargo.toml")
    
with open("README.md", encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="pyspector",
    version=version,
    author="ParzivalHack",
    keywords="static analysis security python rust",
    description="A high-performance, security-focused static analysis tool for Python, powered by Rust.",
    long_description=long_description,
    long_description_content_type="text/markdown",
    license="Apache-2.0",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    rust_extensions=[
        RustExtension(
            "pyspector._rust_core",
            path=cargo_toml_path,
            debug=False,
        )
    ],
    python_requires=">=3.9",
    install_requires=[
        "click>=8.0",
        "toml>=0.10",
        "requests>=2.25",
        "sarif-om>=1.0",
        "jinja2>=3.0",
        "textual>=0.60",
        "watchdog>=3.0",
        "libcst>=1.1",
        "jsonschema>=4.0",
        "cvss>=3.1",
        'importlib_resources; python_version < "3.9"',
    ],
    extras_require={
        # Test suite (unit + integration); the framework packages are only used to run the
        # bundled fixture applications, never imported by PySpector itself.
        "test": [
            "pytest>=7.0",
            "beautifulsoup4",
            "pyyaml>=6.0",
            "flask>=3.0",
            "fastapi>=0.110",
            "starlette",
            "uvicorn",
            "django>=4.2",
            "djangorestframework",
            "aiohttp>=3.9",
            "httpx",
        ],
        # Isolated browser oracle for reflected/stored XSS verification.
        "browser": ["playwright>=1.40"],
        # Standalone Linux binary + SBOM (see scripts/release).
        "release": ["pyinstaller>=6.0", "cyclonedx-bom>=4.0"],
    },
    entry_points={
        "console_scripts": [
            "pyspector = pyspector.cli:cli",
        ],
    },
    include_package_data=True,
    package_data={
        "pyspector": [
            "rules/*.toml",
            "schemas/*.json",
            "corpus/*.json",
            "corpus/*/*.json",
            "corpus/*/recipes/*/*.json",
            "corpus/*/recipes/*.json",
            "verify/instrument/_probe_runtime.py",
        ],
    },
    zip_safe=False,
)
