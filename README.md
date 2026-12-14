<img width="2048" height="681" alt="image" src="https://github.com/user-attachments/assets/0093a5d2-d1c9-45dd-b129-2de196f3be1f" />

# High-Performance Python/Rust Graph-Based SAST Framework

[![Awesome](https://awesome.re/badge.svg)](https://github.com/ritwiktiwari/awesome-python-rs)
[![Powered By](https://img.shields.io/badge/Powered%20By-SecurityCert-purple)](https://www.securitycert.it/)
[![Total PyPI Downloads](https://static.pepy.tech/badge/pyspector)](https://pepy.tech/project/pyspector)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/pyspector?period=weekly&units=INTERNATIONAL_SYSTEM&left_color=GRAY&right_color=BLUE&left_text=downloads%2Fweek)](https://pepy.tech/projects/pyspector)
[![latest release](https://img.shields.io/badge/latest%20release-v0.2.2--beta-blue)](https://github.com/ParzivalHack/PySpector/releases/tag/v0.2.2-beta)
[![PyPI version](https://img.shields.io/pypi/v/pyspector?color=blue&label=pypi%20package)](https://pypi.org/project/pyspector/)
[![Python version](https://img.shields.io/badge/Python-3.9%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![Rust version](https://img.shields.io/badge/Rust-stable-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![CodeQL Status](https://github.com/ParzivalHack/PySpector/workflows/CodeQL/badge.svg)](https://github.com/ParzivalHack/PySpector/actions/workflows/github-code-scanning/codeql)
[![Trusted By](https://img.shields.io/badge/Trusted_By-SatoriCI-97ca00?logo=data:image/svg+xml;base64,PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiIHN0YW5kYWxvbmU9Im5vIj8+CjwhLS0gR2VuZXJhdG9yOiBBZG9iZSBJbGx1c3RyYXRvciAxNi4wLjAsIFNWRyBFeHBvcnQgUGx1Zy1JbiAuIFNWRyBWZXJzaW9uOiA2LjAwIEJ1aWxkIDApICAtLT4KCjxzdmcKICAgdmVyc2lvbj0iMS4xIgogICBpZD0iTGF5ZXJfMSIKICAgeD0iMHB4IgogICB5PSIwcHgiCiAgIHdpZHRoPSI1MTIiCiAgIGhlaWdodD0iNTEyIgogICB2aWV3Qm94PSIwIDAgNTExLjk5OTk5IDUxMS45OTk5OSIKICAgZW5hYmxlLWJhY2tncm91bmQ9Im5ldyAwIDAgMTE5MC41NTEgODQxLjg5IgogICB4bWw6c3BhY2U9InByZXNlcnZlIgogICB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciCiAgIHhtbG5zOnN2Zz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjxkZWZzCiAgIGlkPSJkZWZzMjUiIC8+Cgo8cG9seWdvbgogICBmaWxsLXJ1bGU9ImV2ZW5vZGQiCiAgIGNsaXAtcnVsZT0iZXZlbm9kZCIKICAgZmlsbD0iIzBmM2I1ZiIKICAgcG9pbnRzPSI3MTYuMzkzLDUwMy43MjQgNjA0LjI1NCw1NjguNDY4IDQ5Mi4xMTksNTAzLjcyNCAzNzkuOTgsNDM4Ljk4MiAzNzkuOTgsMzA5LjQ4OSAzNzkuOTgsMjc4LjIzNCA2MjQuNjYxLDQxOS41MDEgNjAzLjA3OSw0MzEuOTYzIDQyMy4zMDIsMzI4LjE3OSA0MjMuMzAyLDQxMy45NjcgNTEzLjc3OSw0NjYuMjA2IDYwNC4yNTQsNTE4LjQ0MiA2OTQuNzMyLDQ2Ni4yMDYgNzc2LjUxMSw0MTguOTgyIDM3OS45OCwxOTAuMDM3IDM1OC42MTQsMTc3LjcwNyAzNTguNjE0LDI2NS45MDUgMzU4LjYxNCwzMDkuNDg5IDM1OC42MTQsNDUxLjMxMyA0ODEuNDMxLDUyMi4yMjEgNjA0LjI1NCw1OTMuMTM3IDcyNy4wNyw1MjIuMjIxIDg0MS4yMTEsNDU2LjMzIDgxOS44NDUsNDQ0ICIKICAgaWQ9InBvbHlnb24yIgogICB0cmFuc2Zvcm09Im1hdHJpeCgwLjg4MzQxMzk2LDAsMCwwLjg4MzQxMzk2LC0yNzcuNjM4NTcsLTE3LjUxNzc3MykiCiAgIHN0eWxlPSJmaWxsOiMwNWE1NTE7ZmlsbC1vcGFjaXR5OjEiIC8+PHBvbHlnb24KICAgZmlsbC1ydWxlPSJldmVub2RkIgogICBjbGlwLXJ1bGU9ImV2ZW5vZGQiCiAgIGZpbGw9IiNhNWNkMzkiCiAgIHBvaW50cz0iNDkxLjczNSwxMTUuNTA3IDYwMy44NzQsNTAuNzcgNzE2LjAwOSwxMTUuNTA3IDgyOC4xNDcsMTgwLjI0OCA4MjguMTQ3LDMwOS43MyA4MjguMTQ3LDM0MC45OTQgNTgzLjQ2NiwxOTkuNzI5IDYwNS4wNSwxODcuMjY1IDc4NC44MjgsMjkxLjA1MSA3ODQuODI4LDIwNS4yNjIgNjk0LjM0OSwxNTMuMDI0IDYwMy44NzQsMTAwLjc4NiA1MTMuMzk1LDE1My4wMjQgNDMxLjYxOCwyMDAuMjQ4IDgyOC4xNDcsNDI5LjE5MiA4NDkuNTE0LDQ0MS41MjIgODQ5LjUxNCwzNTMuMzI1IDg0OS41MTQsMzA5LjczIDg0OS41MTQsMTY3LjkxNyA3MjYuNjk3LDk3LjAwOCA2MDMuODc0LDI2LjA5MiA0ODEuMDU4LDk3LjAwOCAzNjYuOTE5LDE2Mi44OTggMzg4LjI4NSwxNzUuMjI5ICIKICAgaWQ9InBvbHlnb240IgogICB0cmFuc2Zvcm09Im1hdHJpeCgwLjg4MzQxMzk2LDAsMCwwLjg4MzQxMzk2LC0yNzcuNjM4NTcsLTE3LjUxNzc3MykiCiAgIHN0eWxlPSJmaWxsOiMwNmFlZWY7ZmlsbC1vcGFjaXR5OjEiIC8+PHBhdGgKICAgZmlsbC1ydWxlPSJldmVub2RkIgogICBjbGlwLXJ1bGU9ImV2ZW5vZGQiCiAgIGZpbGw9IiNhNWNkMzkiCiAgIGQ9Im0gMjU2LjE2Nzg0LDM0Mi42NjQyNCAxOC4wMjk2LDEwLjQxNTQ1IC0xOC4wMjk2LDEwLjQwNzUgdiA3Ni45OTMwNiBsIDc5LjkyNzc3LC00Ni4xNDk1NSA3Mi4yNDY0NywtNDEuNzE1NjkgaCAwLjAwNiBMIDI1Ni4xNjc4NCwyNjQuNzUwNjYgWiBtIDAsMTYzLjgwMzUgdiAtMjEuNzk1NTkgbCA5OS4wNjUxNiwtNTcuMTk5MjkgOTEuMzkwOTQsLTUyLjc1NjYgMTguODc1MDMsMTAuODkzMzggLTEwMC44Mjc1Nyw1OC4yMTUyMSB6IgogICBpZD0icGF0aDYiCiAgIHN0eWxlPSJzdHJva2Utd2lkdGg6MC44ODM0MTQ7ZmlsbDojYTZjZTM5O2ZpbGwtb3BhY2l0eToxIiAvPjxwYXRoCiAgIGZpbGwtcnVsZT0iZXZlbm9kZCIKICAgY2xpcC1ydWxlPSJldmVub2RkIgogICBmaWxsPSIjMGYzYjVmIgogICBkPSJtIDQ1My45NTgwNSwyODMuNzIyODYgLTEyMy4xMDEwOSwtNzEuMDcwNjUgLTY3LjQ3NjA0LDM4Ljk1MjM3IDE5MC41NzcxMywxMTAuMDMxODYgMTguODc1MDIsMTAuODkyNDkgViAyOTQuNjE0NDcgMjU2LjEwMjA0IDEzMC44MjI0NSBsIC0wLjEyMTkxLC0wLjA2ODkgLTE4Ljg3NDE0LDEwLjg5NDI2IDAuMTIxMDMsMC4wNjg5IHYgMTE0LjM4NTMzIHogbSAtMTA0LjAyOTA3LC04Mi4wODQxOCA2NS42MzU4OSwtMzcuODg5NjIgMC4xMjEwMywwLjA2NzEgdiA3NS43ODQ1NSB6IgogICBpZD0icGF0aDgiCiAgIHN0eWxlPSJzdHJva2Utd2lkdGg6MC44ODM0MTQ7ZmlsbDojMDA3NmJmO2ZpbGwtb3BhY2l0eToxIiAvPjwvc3ZnPgo=)](https://satori.ci/)
[![Discord](https://img.shields.io/discord/783304196072931329?label=Online&logo=discord&logoColor=white&color=5865F2)](https://discord.gg/dPq2N34hts)

> Need more from PySpector? [Contact us!](mailto:pyspector@biz.securitycert.it)

PySpector is a State-of-the-Art Static Analysis Security Testing (SAST) framework, built in Rust for next-gen performances, made for modern Python projects and large codebases. Unlike traditional linters, PySpector utilizes a **Flow-Sensitive, Inter-Procedural Taint Engine** to track untrusted data across complex function boundaries and control flow structures.

By compiling the core analysis engine to a native binary, PySpector avoids the performance limitations of traditional Python-only tools. This makes it well-suited for CI/CD pipelines and local development environments where speed and scalability matter.

PySpector is designed to be both comprehensive and intuitive, offering a multi-layered analysis approach that goes beyond simple pattern matching to understand the structure and data flow of your Python application.

## This fork: proof, fixes and verified self-improvement

This branch makes PySpector an **auto-evolving security analyzer** for Python web applications. The static taint engine
documented below finds attacker-controlled data that reaches dangerous sinks. On top of it, this fork:

- **proves exploitability**: it starts the application in a disposable sandbox and reproduces each request-driven
  finding with a harmless exploit, negative and legitimate controls, and this run's canary observed at the planned
  sink;
- **proves fixes**: it proposes a minimal fix and proves that the same exploit no longer works while the controls and
  the project's own tests still pass;
- **researches on its own**: `pyspector online` scans freshly pushed public Python repositories that can be reported
  privately, has every result peer-reviewed, and files the approved ones privately in Satori with a CVSS 4.0 vector;
- **improves itself, verifiably**: every proof is anonymised into detection, exploit and fix recipes, which are promoted
  only on evidence, review and a repository-level holdout, and quarantined on any regression.

AI may propose request shapes, draft fix candidates and review results, but it cannot declare a vulnerability or a fix
real: only deterministic runtime evidence can. Details: [PySpector Online (satori)](#pyspector-online-satori).

### Hack yourself. Fix yourself.

We run PySpector continuously against Python repositories freshly pushed to GitHub. It finds vulnerabilities, proves
they are exploitable, proves a fix, and files them privately with the contact channel their developers published, so
they can be told before anyone else.

But why wait until vulnerable code is published?

Imagine bringing this entire process into your continuous integration pipeline. Every time you push code, PySpector
detects potential vulnerabilities, attempts to exploit them, generates patches and validates the fixes. Automatically.

Don't just scan your code.

**Hack yourself. Fix yourself.**

## Table of Contents

- [This fork: proof, fixes and verified self-improvement](#this-fork-proof-fixes-and-verified-self-improvement)
- [Demo Video](#demo-video)
- [Getting Started](#getting-started)
- [Key Features](#key-features)
- [Core Engine Architecture](#core-engine-architecture)
- [How It Works](#how-it-works)
- [Performance Benchmarks](#performance-benchmarks)
- [Usage](#usage)
- [Triaging and Baselining](#triaging-and-baselining-findings)
- [Automation and Integration](#automation-and-integration)
- [PySpector AI Agent Skill](#pyspector-ai-agent-skill)
- [SARIF Output and Security Tool Integration](#sarif-output-and-security-tool-integration)
- [Frequently Asked Questions](#frequently-asked-questions)
- [PySpector Online (satori)](#pyspector-online-satori)

## Demo Video

https://github.com/user-attachments/assets/d91b9d8a-4411-4f90-84bd-69852d27a5b5

## Getting Started

### Prerequisites

- **Python**: Python 3.9 – 3.14 supported (Python 3.9 or newer, up to 3.14).
- **Rust**: The Rust compiler (`rustc`) and Cargo package manager are required. You can easily install the **Rust toolchain** via [rustup](https://rustup.rs/) and verify your installation by running `cargo --version`.

### Installation

It is **highly recommended** to install PySpector in a dedicated Python 3.14 venv.

#### Create a Virtual Environment:

- **Linux (Bash)**:

  ```bash
  # Download Python 3.14
  python3.14 -m venv venv
  source venv/bin/activate
  ```

- **Windows (PowerShell)**:

  ```powershell
  # Download Python 3.14 from the Microsoft Store and run:
  python3.14 -m venv venv
  .\venv\Scripts\Activate.ps1
  # or, depending on the Python 3.14 installation source:
  .\venv\bin\Activate.ps1
  ```

With PySpector being on PyPI, installation is as simple as running:

```bash
pip install pyspector
```

## Key Features

- **Flow-Sensitive Analysis:** Utilizes a Control Flow Graph (CFG) to track variable states sequentially, accurately distinguishing between safe and vulnerable code paths.

- **Inter-Procedural Taint Tracking:** Propagates untrusted data across function boundaries using global fixed-point iteration and function summaries.

- **Context-Aware Summaries:** Sophisticated mapping of which function parameters flow to return values, allowing for high-precision tracking through complex utility functions.

- **Multi-Engine Hybrid Scanning:**
  - **Regex Engine:** High-speed scanning for secrets, hardcoded credentials, and configuration errors.

  - **AST Engine:** Deep structural pattern matching to find Python-specific anti-patterns.

  - **Graph Engine:** Advanced CFG and Call-Graph-based data flow analysis for complex vulnerability chains.

- **Fastest Market Performances:** Core analysis engine implemented in Rust with `Rayon` for multi-threaded parallelization.

- **AI-Agent Security:** Specialized rulesets designed to identify prompt injection, insecure tool use, and data leakage in LLM-integrated Python applications.

## Core Engine Architecture

PySpector v0.1.5 represents a shift from partially-static pattern matching, to a full graph-based analysis engine:

1. **AST Parsing:** Python source is converted into a structured JSON AST, for semantic analysis.
2. **Call Graph Construction:** PySpector builds a project-wide map of function definitions, and call sites to enable cross-file analysis.
3. **CFG Generation:** Each function is decomposed into a Control Flow Graph (CFG), allowing the engine to understand the order of operations and conditional Python logic.
4. **Fixed-Point Taint Propagation:** Using a Worklist Algorithm, the engine propagates "taint" from defined **Sources** to **Sinks**, while respecting **Sanitizers** that clean the data along the way.

## How It Works

PySpector's hybrid architecture is key to its performance and effectiveness.

- **Python CLI Orchestration:** The process begins with the Python-based CLI. It handles command-line arguments, loads the configuration and rules, and prepares the target files for analysis. For each Python file, it uses the native ast module to generate an Abstract Syntax Tree, which is then serialized to JSON.

- **Invocation of the Rust Core:** The serialized ASTs, along with the ruleset and configuration, are passed to the compiled Rust core. The handoff from Python to Rust is managed by the pyo3 library.

- **Parallel Analysis in Rust:** The Rust engine takes over and performs the heavy lifting. It leverages the rayon crate to execute file scans and analysis in parallel, maximizing the use of available CPU cores. It builds a complete call graph of the application to understand inter-file function calls, which is essential for the taint analysis module.

- **Results and Reporting:** Once the analysis is complete, the Rust core returns a structured list of findings to the Python CLI. The Python wrapper then handles the final steps of filtering the results based on the severity threshold and the baseline file, and generating the report in the user-specified format.

This architecture combines the best of both worlds: a flexible, user-friendly interface in Python and a high-performance, memory-safe analysis engine in Rust :)

## Performance Benchmarks

Performance benchmarks demonstrate PySpector's competitive advantages in SAST scanning speed while maintaining comprehensive security analysis.

> Performance benchmarks were executed in a deterministic and controlled environment, ensuring repeatable and unbiased measurements

You can read and download for free the full technical whitepaper here:
[PySpector Performance Benchmark: A Comparative Speed and Resource-Efficiency Analysis Against Bandit and Semgrep Across Eight Open-Source Python Codebases.pdf](https://github.com/user-attachments/files/31597398/PySpector.Performance.Benchmark.A.Comparative.Speed.and.Resource-Efficiency.Analysis.Against.Bandit.and.Semgrep.Across.Eight.Open-Source.Python.Codebases.pdf)


### Benchmark Results

<img width="3780" height="2190" alt="pyspector_benchmark_graphs" src="https://github.com/user-attachments/assets/6d45ff1a-6cae-4e0c-946c-1418b76d438a" />

#### Comparative analysis across eight real-world Python codebases (Flask, Click, FastAPI, Scrapy, Ansible, Keras, Pandas, Django), ranging from 10,493 to 348,032 lines of Python code, shows:

| Metric | PySpector | Bandit | Semgrep |
|--------|-----------|---------|---------|
| **Average Throughput** | 18,448 lines/sec | 8,891 lines/sec | 5,039 lines/sec |
| **Relative to PySpector** | Fastest (reference) | 2.1x slower | 3.7x slower |
| **Peak Memory Usage** | 973 MB average | Not measured in this benchmark | Not measured in this benchmark |
| **CPU Utilization** | 4.09 of 16 cores average (multi-core, scales with codebase size) | Not measured in this benchmark | Not measured in this benchmark |

> **Note on throughput figures:** the numbers above reflect this specific, controlled benchmark's average across eight repositories under identical, dedicated resource allocation, and are the figures we stand behind as objective and reproducible. Under more favorable, less constrained conditions, PySpector has independently been observed **exceeding 50,000 to 55,000 lines of code per second** on large codebases such as Django. That figure was not produced under the controlled methodology described here, so it is not included in the comparison table above, but we can confirm we have measured it multiple times, on different large codebases, in unrelated tests.

### Key Performance Characteristics

- **Speed**: Achieves an average of 18,448 lines of code per second, roughly 2.1x faster than Bandit and 3.7x faster than Semgrep, across codebases ranging from 10k to 348k lines of Python
- **Scalability**: Maintains a clear throughput lead over both comparison tools even on the largest codebases tested (up to 348k lines of Python)
- **Resource Profile**: Multi-core Rust engine automatically scales CPU utilization from around 2 cores on small codebases up to 8 or more cores on large ones
- **Consistency**: Lower run-to-run variance than both comparison tools across repeated runs on the same codebase

### System Requirements for Optimal Performance

- **Minimum**: 4 CPU cores, 2 GB RAM
- **Recommended**: 8+ CPU cores, 4+ GB RAM for large codebases (peak observed memory usage was approximately 2.2 GB on the largest tested repository)
- **Storage**: SSD recommended for large repository scanning

### Benchmark Methodology

Performance testing conducted on:

- **Test Environment**: Dedicated Linux-based cloud compute instances via Satori CI (16 vCPUs, 120 GB RAM)
- **Test Projects**: 8 real-world Python repositories spanning multiple domains (10,493 to 348,032 lines of Python code)
- **Measurement**: Median and average across 5 runs per tool per repository
- **Comparison**: Head-to-head against Bandit and Semgrep, scanning identical codebases under identical resource allocation

_Full benchmark data, including raw per-run results, and the exact tool configurations, is available in [benchmarks/speed](https://github.com/ParzivalHack/PySpector/tree/main/benchmarks/speed) for transparency and reproducibility._

## Usage

PySpector is operated through a straightforward command-line interface.

### Running a Scan

The primary command is `scan`, which can target a local file, a directory, or even a remote Git repository.

```bash
pyspector scan [PATH or --url REPO_URL] [OPTIONS]
```

### Examples:

- **Scan a single file**

```bash
pyspector scan /path/to/your/project
```

- **Scan a local directory and save the report as HTML:**

```bash
pyspector scan /path/to/your/project -o report.html -f html
```

- **Scan a public GitHub repository:**

```bash
pyspector scan --url https://github.com/username/repo.git
```

### Wizard Mode for Beginners

<img width="864" height="1098" alt="image" src="https://github.com/user-attachments/assets/5094fef9-73d1-4d34-b530-9498d923a514" />

- **Use the `--wizard` flag to enter the guided scan mode, perfect for 1st time users and beginners or students:**

```bash
pyspector scan --wizard
```

### Watching for Changes

The `watch` command continuously monitors a directory or file and re-runs the scan whenever a `.py` file is created, modified, or deleted, ideal for real-time feedback during development.

```bash
pyspector watch [PATH] [OPTIONS]
```

#### Options

| Option | Description |
|--------|-------------|
| `path` | Directory or file to watch (required) |
| `-s, --severity LEVEL` | Minimum severity to report: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` (default: `LOW`) |
| `--ai` | Enable AI/LLM vulnerability scanning rules |
| `-c, --config FILE` | Path to a `pyspector.toml` config file |
| `--debounce SECONDS` | Wait time after last change before re-scanning (default: 1.0s) |
| `--debug` | Show verbose progress output |
| `--msg BOOL` | Enable or disable the rotating contact message shown below the banner (`--msg=True` / `--msg=False`). The setting persists across future runs until changed again, so it only needs to be set once |

#### Examples

- **Watch a project directory for changes:**
```bash
pyspector watch ./my-project
```

- **Watch with minimum HIGH severity:**
```bash
pyspector watch ./my-project --severity HIGH
```

- **Watch with debounce (wait 2s after last change):**
```bash
pyspector watch ./my-project --debounce 2.0
```

On each re-scan, only **new** and **resolved** findings are printed, so you can track your security posture as you code. Exit with `Ctrl+C`.

### Scan for AI and LLM Vulnerabilities

<img width="970" height="1096" alt="image" src="https://github.com/user-attachments/assets/14bac1c0-eae2-4dab-ab40-8047b46bbac8" />

- **Use the `--ai` flag to enable a specialized ruleset, for projects using Large Language Models:**

```bash
pyspector scan /path/to/your/project --ai
```

### Scan for Supply-Chain CVEs in Dependencies

<img width="954" height="962" alt="image" src="https://github.com/user-attachments/assets/f2ce535f-84d6-4a8a-8399-0666b7806da3" />

- **Use the `--supply-chain` flag to check your project dependencies for known CVEs:**

```bash
pyspector scan /path/to/your/project --supply-chain
```

## Triaging and Baselining Findings

<img width="871" height="950" alt="image" src="https://github.com/user-attachments/assets/8ad8e8b9-528a-426f-96e3-c0a66c2c683d" />

PySpector includes an interactive triage mode to help manage and baseline findings. This allows you to review issues and mark them as "ignored" so they don't appear in future scans.

- **Generate a JSON report:**

```bash
pyspector scan /path/to/your/project -o report.json -f json
```

- **Start the triage TUI:**

```bash
pyspector triage report.json
```

Inside the TUI, you can navigate with the arrow keys, press i to toggle the "ignored" status of an issue, and s to save your changes to a .pyspector_baseline.json file. This baseline file will be automatically loaded on subsequent scans.

## PySpector AI Agent Skill

PySpector ships with a `SKILL.md`, following the [Agent Skills](https://github.com/anthropics/skills) format supported by agents such as Claude Code, OpenAI Codex, Google Antigravity, and other agentic coding tools. It allows your agent to conduct a **complete security audit** of your Python codebase with the help of **PySpector's power and speed**: the agent installs PySpector (including the Rust toolchain via rustup, if missing), verifies the setup, inspects `pyspector --help` and `pyspector scan --help` to learn the current flags, selects scan options appropriate to your codebase (i.e. `--ai` for LLM-integrated projects, `--supply-chain` for dependency CVE checks), runs the scan, statically re-verifies each finding against your source files before reporting it, and produces a report you can read directly.

To add a skill to Claude Code, simply create the necessary directories by running `mkdir -p ~/.claude/skills/pyspector`, then drop PySpector's SKILL.md file there, launch Claude Code inside your local codebase directory with `claude` and invoke it simply with `/pyspector`.

<img width="1600" height="253" alt="image" src="https://github.com/user-attachments/assets/de539a62-8a7e-4674-a77d-264e0ef42ca0" />


See [`SKILL.md`](./SKILL.md) for the full workflow definition.

## Automation and Integration

PySpector includes Shell helper scripts, a pre-commit hook, and much more, to integrate security scanning directly into your operational workflows and CI/CD pipelines.

## SARIF Output and Security Tool Integration

PySpector supports exporting scan results in **SARIF (Static Analysis Results Interchange Format)**.  
SARIF is a standardized format used by many security platforms and CI/CD systems to aggregate and visualize static analysis findings.

### Why SARIF?

Using SARIF allows PySpector results to be easily integrated with:

- GitHub Code Scanning
- GitHub Advanced Security
- Security dashboards and DevSecOps pipelines
- Other SAST aggregation platforms

### Example SARIF Output

Below is a simplified example of a SARIF result generated from a PySpector scan:

```json
{
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "PySpector",
          "informationUri": "https://github.com/ParzivalHack/PySpector"
        }
      },
      "results": [
        {
          "ruleId": "PYSEC001",
          "level": "warning",
          "message": {
            "text": "Potential command injection detected"
          }
        }
      ]
    }
  ]
}
```

### CI/CD Integration

SARIF output can be uploaded to platforms like **GitHub Code Scanning** to visualize security findings directly in pull requests and repository security dashboards.

Example workflow:

```bash
pyspector scan ./project -f sarif -o report.sarif
```

The generated `report.sarif` file can then be uploaded to supported security platforms for analysis and visualization.

### Git Pre-Commit Hook

To ensure that no new high-severity issues enter your codebase, you can set up a Git pre-commit hook using the [pre-commit](https://pre-commit.com) framework. The hook will scan your staged Python files before each commit and block it if any HIGH or CRITICAL issues are found.

Add the following to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/ParzivalHack/PySpector
    rev: v0.2.1-beta
    hooks:
      - id: pyspector
```

Then install the hook:

```bash
pre-commit install
```

You can bypass the hook for a single commit using `git commit --no-verify`.

## Scheduled Scans with Cron

For continuous monitoring, you can schedule regular scans of your projects using a cron job. PySpector provides an interactive script to help you generate the correct crontab entry.

**To generate your cron job command, run:**

```bash
./scripts/setup_cron.sh
```

## 🛡️ Security Hall of Fame

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- prettier-ignore-start -->
<!-- markdownlint-disable -->
<table>
  <tbody>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://satori.ci/"><img src="https://avatars.githubusercontent.com/u/89515805?v=4?s=100" width="100px;" alt="satoridev01"/><br /><sub><b>satoridev01</b></sub></a><br /><a href="#security-satoridev01" title="Security">🛡️</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/Shinigami81"><img src="https://avatars.githubusercontent.com/u/122274261?v=4?s=100" width="100px;" alt="Shinigami"/><br /><sub><b>Shinigami</b></sub></a><br /><a href="#security-Shinigami81" title="Security">🛡️</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://youtube.com/fantasm"><img src="https://avatars.githubusercontent.com/u/35772301?v=4?s=100" width="100px;" alt="fg0x0"/><br /><sub><b>fg0x0</b></sub></a><br /><a href="#security-fg0x0" title="Security">🛡️</a></td>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/arpitjain099"><img src="https://avatars.githubusercontent.com/u/3242828?v=4?s=100" width="100px;" alt="arpitjain099"/><br /><sub><b>arpitjain099</b></sub></a><br /><a href="#security-arpitjain099" title="Security">🛡️</a></td>
    </tr>
  </tbody>
</table>

<!-- markdownlint-restore -->
<!-- prettier-ignore-end -->

<!-- ALL-CONTRIBUTORS-LIST:END -->

This project follows the [all-contributors](https://github.com/all-contributors/all-contributors) specification.

## Frequently Asked Questions

<details>
<summary>Why is my scan slow?</summary>

A slow scan? Are you sure you're using PySpector? (xD). Jokes apart, scan speed reduces as the codebase grows (so, for example, a 500k LoC codebase will take more time to get scanned, than a 10k LoC one), but recent benchmarks show that PySpector still achieves a scanning throughput substantially higher than other Python SAST tools

</details>

<details>
<summary>Do I need Rust installed to use PySpector?</summary>

Yes. PySpector includes a Rust analysis core, so local installation from source requires the Rust toolchain. Install Rust with [rustup](https://rustup.rs/), then verify the setup with `cargo --version` before installing or building PySpector.

</details>

<details>
<summary>What can I scan?</summary>

You can use `pyspector scan` with a local Python file, a local project directory, or a public Git repository URL:

```bash
pyspector scan ./my-python-project
pyspector scan --url https://github.com/username/repo.git
```

</details>

<details>
<summary>How can I choose the report format?</summary>

Use `-f` to select the output format and `-o` to write the report to a file. For example:

```bash
pyspector scan ./my-python-project -f json -o report.json
pyspector scan ./my-python-project -f html -o report.html
pyspector scan ./my-python-project -f sarif -o report.sarif
```

</details>

<details>
<summary>How should I handle false positives?</summary>

Generate a JSON report, then open the triage TUI:

```bash
pyspector scan ./my-python-project -f json -o report.json
pyspector triage report.json
```

Inside the TUI, mark findings as ignored (by pressing `i` inside the TUI) and save the baseline (with `s`). Future scans can use that baseline so already reviewed findings do not keep reappearing.

</details>

<details>
<summary>When should I use the AI and supply-chain modes?</summary>

Use `--ai` when scanning projects that integrate with LLMs or AI agents. Use `--supply-chain` when you want dependency checks for known CVEs:

```bash
pyspector scan ./my-python-project --ai
pyspector scan ./my-python-project --supply-chain
```

</details>

<details>
<summary>How do I enable debug output?</summary>

Use `--debug` to print verbose internal details during analysis, which is useful for troubleshooting false positives or unexpected results:

```bash
pyspector scan ./my-python-project --debug
```

</details>

<details>
<summary>How do I disable the contact message shown below the banner?</summary>

PySpector occasionally shows a rotating message below the banner with contact info. Use `--msg=False` to turn it off, or `--msg=True` to turn it back on. The setting is persisted to a per-user preferences file, so it only needs to be set once and applies to all future runs of `scan`, `watch`, and the wizard:

```bash
pyspector scan ./my-python-project --msg=False
```

</details>

<details>
<summary>How can I integrate PySpector into CI?</summary>

For CI pipelines, generate SARIF with `-f sarif` and upload it to a compatible security platform, such as GitHub Code Scanning. For local guardrails, use the Git Pre-Commit Hook described above.

</details>

---

## PySpector Online (satori)

> Everything in this section is additive: every existing flag, output format and v1 JSON field behaves exactly as
> described above.

PySpector Online turns a static finding into **proof**. For every *causal*, request-driven finding (Flask,
FastAPI/Starlette, Django/DRF, aiohttp) it starts the application in an isolated sandbox, sends a harmless deterministic
exploit together with a negative and a legitimate control, checks that the planned sink was really reached with this
run's canary, and reports the finding as `verified` only if the malicious input produced the expected effect and the
controls did not. For each verified finding it then searches for a fix, proves it against the exploit, the controls and
the project's own tests, and attaches it as a unified diff. `pyspector online` runs the whole process autonomously on
freshly pushed public repositories, has every result peer-reviewed, files the approved findings privately in Satori and
learns anonymous recipes from each proof.

AI may propose request shapes, rescue a stuck exploit, draft fix candidates and review results, but it cannot declare a
vulnerability or a fix real: only deterministic runtime evidence can.

### How a finding becomes proof

1. **Static analysis.** The Rust taint engine follows attacker-controlled data across functions and files to a
   dangerous sink. A rule catalog classifies each finding as `causal` (reachable through a request), `static-only` or
   `unsupported-framework`; only causal findings are attacked.
2. **Application model.** Routes, inputs, authentication and entry points are recovered statically from the
   framework's own registration code. When a directory holds several applications, each finding is verified on the one
   that serves its route.
3. **Sandbox.** The application is built from what the project declares: its base image, Python version, requirements,
   environment and Compose services. The databases and caches it needs start as sidecars from official images, and its
   migrations run. A start that fails on a missing setting, secret, system library or database is remedied from the
   error the application reports. When a route needs a user, a sandbox account is created and signed in through the
   application's own routes.
4. **Exploitation.** Native planners cover 21 vulnerability families, among them command, code and SQL injection,
   SSTI, SSRF, path traversal, XSS (in a headless browser), XXE, insecure deserialization, NoSQL injection, JWT forgery,
   ReDoS and Zip Slip. Applicable exploit recipes are replayed; online, one bounded AI alternative follows, and one AI
   rescue only after sink or canary evidence. Every attempt is judged by the same oracles and controls: an HTTP status,
   an error or a timing alone is never proof.
5. **Fixing.** Recipe codemods come first, then the 16 allowlisted LibCST operators, then (online) AI fix candidates
   with a recovery round. Every candidate must pass the same six-step proof.
6. **Peer review** (online). An adversarial reviewer checks the evidence and the fix and may only publish, hold, ask
   for another fix or drop a false positive.
7. **Disclosure and learning** (online). Approved findings are filed privately in Satori with a CVSS 4.0 vector
   derived from the proof, and each proof is anonymised into recipe evidence.

### Install

```bash
# from source (compiles the Rust engine; needs Rust and Python 3.9+)
pip install .                          # in a checkout of the satori branch
pip install ".[release]"               # + PyInstaller for building the standalone binary

# or the standalone Linux x86-64 binary of the latest release (verifies its SHA-256 before installing)
curl --proto '=https' --tlsv1.2 -fsSL -O \
  https://github.com/satoridev01/PySpector/releases/latest/download/pyspector-x86_64-unknown-linux-gnu.tar.gz
curl --proto '=https' --tlsv1.2 -fsSL -O \
  https://github.com/satoridev01/PySpector/releases/latest/download/pyspector-x86_64-unknown-linux-gnu.tar.gz.sha256
sha256sum -c pyspector-x86_64-unknown-linux-gnu.tar.gz.sha256 && tar -xzf pyspector-x86_64-unknown-linux-gnu.tar.gz
```

The production Satori playbook [`code/python/pyspector.yml`](https://github.com/satorici/playbooks/blob/main/code/python/pyspector.yml)
does exactly this and then runs the scan below.
Docker is needed for the default sandbox (see [Runtimes](#runtimes)).

### Verify and fix

```bash
pyspector scan ./my-flask-app -f json --verify strict --fix            # Docker sandbox (default)
PYSPECTOR_DISPOSABLE=1 pyspector scan . -f json --verify strict --fix --runtime local   # only inside a throw-away VM/container
```

`--verify [strict|lenient]` adds exploitation results, `--fix` (requires `--verify`) adds proven fixes. Your files are
never modified: a fix is a diff you apply yourself (`git apply fix.diff`). Useful options: `--verify-timeout`,
`--max-attempts`, `--docker-cpus/--docker-memory/--pids-limit`, `--recipes/--no-recipes`, `--corpus DIR`,
`--allow-incomplete`, `--events-file FILE` (structured timing events; `PYSPECTOR_VERIFY_PROGRESS=1` streams them to
stderr, keeping stdout a clean report).

`--ai-exploit` and `--ai-fix` (opt-in for `scan`) add the AI exploit and fix lanes; they need the `claude` CLI (Claude
Code) on PATH, and `--ai-model`/`--ai-rescue-model` choose the models. By default the lanes use your Claude login; to
use any Anthropic-compatible endpoint instead, set `LLM_API_KEY` and `LLM_BASE_URL` in the environment, never on the
command line. Whatever a model proposes still has to pass the same exploit, controls and proof.

The JSON report is **v2: purely additive**. `{"summary": {"issue_count": N}, "issues": [...]}` and every v1 per-issue key
(`rule_id, cwe, description, file_path, line_number, code, severity, remediation`) are unchanged and come first.

```jsonc
{
  "summary": {"issue_count": 2},
  "issues": [{
    "rule_id": "PY103", "cwe": "CWE-78", "file_path": "app.py", "line_number": 22, "severity": "High", "...": "(v1 keys)",
    "finding_id": "pys1-cedd4e92a6dece88",              // stable, line-independent semantic id
    "classification": "causal",                          // causal | static-only | unsupported-framework
    "family": "command-injection", "verifier": "command",
    "source": {"kind": "http-query", "name": "host", "expression": "request.args.get(\"host\")"},
    "sink":   {"call": "os.system", "argument": {"index": 0, "expression": "\"echo \" + host"}},
    "trace":  [{"kind": "source"}, {"kind": "assign"}, {"kind": "sink"}],
    "entry":  {"framework": "flask", "route": {"path": "/ping", "methods": ["GET"]}},
    "exploitation": {
      "outcome": "verified",                             // verified | not-reproduced | inconclusive | skipped | static-only | ...
      "controls": [{"name": "negative", "kind": "negative", "passed": true, "effect_observed": false},
                   {"name": "legitimate", "kind": "legitimate", "passed": true}],
      "evidence": {"sink":   {"file": "app.py", "line": 22, "matched_planned_sink": true, "carries_canary": true},
                   "oracle": {"kind": "canary-file", "observed": true}}
    },
    "poc": {"command": "curl -sS -i -X GET 'http://127.0.0.1:PORT/ping?host=...'"},
    "fix": {
      "outcome": "proven", "operator": "shell-free-argument-execution", "diff": "--- a/app.py\n+++ b/app.py\n...",
      "validation": {"steps": [{"name": "reproduce-original", "passed": true}, {"name": "apply-codemod", "passed": true},
                               {"name": "build-and-tests", "passed": true}, {"name": "exploit-blocked", "passed": true},
                               {"name": "controls-preserved", "passed": true}, {"name": "restore-and-reproduce", "passed": true}]}
    }
  }],
  "schema_version": 2, "scanner": {"name": "pyspector", "version": "0.2.2"},
  "verify": {"mode": "strict", "runtime": "docker", "summary": {"total": 2, "verified": 1, "fixes_proven": 1}}
}
```

`verified` always means causal proof (the malicious input produced the effect, the negative control did not, the planned
sink was observed with this run's canary); an HTTP 4xx/5xx alone is never proof, and infrastructure trouble is
`inconclusive`, never a security result. Static-only findings (embedded secrets, weak crypto, dependency advisories,
configuration smells) are never claimed exploitable.

### Attack surface and explanations

```bash
pyspector routes ./my-app                         # method, path, authentication, inputs and handler of every route
pyspector routes ./my-app --json                  # the same, as JSON
pyspector routes ./my-app --openapi -o api.json   # an OpenAPI 3.1 document of them
pyspector explain PY101                           # what a rule detects, whether a request can exploit it, how it is proven and fixed
pyspector explain pys1-cedd4e92 --report scan.json   # one finding of a JSON report, by finding id or fingerprint prefix
pyspector explain --list                          # every rule id
```

The routes come from the same static discovery the verifier attacks (Flask, FastAPI/Starlette, Django/DRF, aiohttp):
nothing of the project runs. A route another application object of the same directory serves is marked as such.

### Runtimes

| runtime | where untrusted repository code runs | when |
|---|---|---|
| `docker` (default when a daemon is reachable) | containers: read-only root, all capabilities dropped, no Docker socket, no host mounts except a read-only project copy, CPU/memory/pids limits, offline per-run internal network, non-root | everywhere Docker is available |
| `local` (`--runtime local` / `--local`) | host processes on loopback | **only** in an already disposable environment: `PYSPECTOR_DISPOSABLE=1` or `/.dockerenv`; otherwise PySpector refuses |

Route and entrypoint discovery is always static; no repository code runs on your host outside the sandbox.

### Online controller

```bash
pyspector online --preflight                 # Docker, git, disk, GitHub token, claude CLI, Satori profile
pyspector online --estimate                  # how long the queue will take, from past runs (no network)
pyspector online --since 24h --min-stars 5 --limit 50 --run-minutes 120
pyspector online --since 30d --peer-review --satori-sync   # review every result, file the approved ones in Satori
pyspector online                             # the same command again resumes: finished repositories are skipped
PYSPECTOR_DISPOSABLE=1 pyspector online --repos repos.txt --local-only --runtime local --no-evolve   # hermetic, no AI
```

- **Discovery.** GitHub search for Python repositories pushed in the window (`--since`, default 24h; `--until`,
  `--min-stars`, `--limit`, `--language`), without forks or archived repositories. The window is split by push date to
  get past GitHub's 1,000-result cap, and the windows already covered are remembered. `--repos FILE` replaces
  discovery. `GITHUB_TOKEN`/`GH_TOKEN` gives a useful rate limit. Repositories larger than `--max-size-kb` (100 MiB)
  are skipped, checked again after a hardened clone.
- **Only reportable repositories.** A repository is analysed only when its developers can be told privately: GitHub
  private vulnerability reporting, an email from its security policy (`SECURITY.md`, `security.txt`), packaging
  metadata, contact files or README/CONTRIBUTING, the owner's public email or profile README, or a LinkedIn profile the
  owner lists among their GitHub social accounts. `--analyze-uncontactable` overrides.
- **Not twice.** With `--satori-sync`, repositories Satori already holds an issue or advisory for are not analyzed
  again: they are listed before the first job (a pass whose listing fails does not start) and every 30 minutes,
  and a repository synchronized during the pass joins them at once. `--analyze-reported` overrides.
- **Focus.** Heavy machine-learning projects, intentionally vulnerable projects and low-value vulnerability families
  are skipped by default (`--verify-heavy-ml`, `--verify-intentionally-vulnerable`, `--verify-all-families`).
- **Capacity.** `--concurrency`, or automatic sizing from `--utilization` (0.8) with a live governor over CPU, memory
  and disk; separate AI and deterministic worker pools (`--parallel-ai`, `--parallel-no-ai`); Docker leftovers are
  swept as the run goes.
- **Budgets.** `--verify-timeout`, `--fix-timeout`, `--build-timeout`, `--clone-timeout`, `--max-attempts` per
  finding and `--repo-attempts` per repository. With `--run-minutes`, new repositories stop being admitted
  `--run-drain-minutes` before the deadline, so in-flight verification, fixing, review and sync can finish.
- **Operation.** A live dashboard in the terminal (`--no-tui`, `--watch`, `--show QUERY`); its Recipes panel follows
  the self-improvement as it happens: the corpus the run learns into by kind and maturity, with what the pass added,
  the findings that consulted a recipe, the exploits and fixes a recipe won, and what was learned and promoted. The
  preflight runs before every pass (`--skip-preflight`). A `stop.flag` in the state directory, SIGINT/SIGTERM or the dashboard stops the pass
  gracefully; interrupted work is requeued and the next pass resumes the same `--state-dir`.
- **AI lanes.** When the `claude` CLI (Claude Code) is on PATH, the exploit, fix and peer-review lanes are on;
  `--no-ai-exploit`, `--no-ai-fix`, `--no-peer-review` or `--local-only` turn them off, and `--ai-model`,
  `--ai-rescue-model` and `--peer-review-model` choose the models. A usage limit pauses model calls until it resets; an
  HTTP 402 (no budget or credit left) stops them for the rest of the run, which finishes with its deterministic
  results.

### Peer review and Satori

- **`--peer-review`.** A restricted reviewer model (no tools, a fixed JSON schema) receives each verified finding's
  evidence and fix and returns exactly one decision: `publish_fixed`, `publish_unfixed`, `retry_fix`,
  `hold_inconclusive` or `delete_false_positive`. On `retry_fix` the controller searches for another fix, up to three
  times, with the reviewer's objections; an exploit the reviewer keeps confirming is then reported without a fix rather
  than held forever. A false positive or a rejected fix quarantines the recipes that produced it.
- **`--satori-sync`.** Only peer-approved findings (`publish_fixed`, `publish_unfixed`) are filed, as private Satori
  executions: one per repository, revision and evidence, idempotent across passes. The issues are confirmed as true
  positives and the repository's contact channels travel with them as tags. Each finding carries PySpector's own CVSS
  4.0 vector, derived from what the proof showed: a network attack through the application's route, privileges only
  when the sandbox user was needed, user interaction for the classes that act in a victim's browser, and the class's
  impact narrowed by what was proven. An authorization or billing error stops the run's remaining syncs.
- Nothing is published on GitHub: PySpector opens no issues and no pull requests.

### Verified self-improvement

PySpector improves through three independent recipe corpora:

- **Detection recipes** add reviewed taint sources, sinks and sanitizers to the static analysis.
- **Exploit recipes** select and parameterise allowlisted request operators; concrete routes and values are recovered
  from the current checkout.
- **Fix recipes** select one of the allowlisted fix operators, with typed parameters.

Recipes are data, never code: a closed JSON Schema (v2) and a semantic validator check them, and a recipe's id is a
hash of its content. They cannot contain repository names, revisions, paths, routes, payloads, credentials, responses,
emails or canaries: a privacy lint and the anonymiser's leak check enforce it, and the exact evidence stays private in
the run's `--state-dir`.

A recipe moves through `guidance -> candidate -> stable`, one level at a time, and any recipe can end `quarantined`.
Maturity is computed from evidence (the lower of what a recipe claims and what it earned), never trusted from the
JSON, and quarantine is sticky. Promotion needs a valid, privacy-clean recipe that states its constraints, positive and
negative fixtures, positive proofs, and a review attestation bound to the recipe's SHA-256, issued by deterministic
checks without any model (optionally HMAC-signed with `PYSPECTOR_ATTEST_KEY`). Stable additionally needs independent
repository shapes, a passed holdout and no regression of another stable recipe. Repositories are split into train and
holdout by a salted hash, so a recipe is never measured on the repository it came from. A false match, a regression,
an unsafe event, or a peer-review false positive or rejected fix quarantines the recipe. Every reuse must still
reproduce the vulnerability and pass the controls on the new checkout.

`pyspector online` turns each proof into recipe evidence; a single observation only makes guidance, which is inert
until promoted. `--no-evolve` uses recipes without learning from the run, and `--publish` (opt-in) commits the
validated recipe files. Stable recipes ship in the package and the release binary and are used by every scan
(`--no-recipes` turns them off; `--corpus DIR` and `--include-candidates` choose others).

```bash
pyspector recipes stats                      # counts by kind and calculated maturity
pyspector recipes validate                   # schema, privacy, canonical ids, manifest
pyspector recipes lint DIR                   # privacy lint
pyspector recipes show ID                    # one recipe with its evidence
pyspector recipes stage|review|promote|publish ...   # the promotion workflow (publish is a dry run by default)
```

Automated publishing may only change the corpus manifest and the recipe files under `src/pyspector/corpus/`, only on
the `satori` branch of satoridev01/PySpector, with a lease on the branch, a local lock and the attestation verified
again.

What recipes buy is measured, not assumed. A benchmark of positive and negative fixture applications, split into train
and holdout, runs the same scan, verify and fix pipeline under five configurations with the same attempt budget: no
recipes, exploit recipes only, fix recipes only, exploit and fix recipes, and every kind including detection recipes.
Every release must pass its holdout gate, which fails on a drop in static recall, a false-positive publication, a
regression or no lift.

### Real findings: benchmark, audit and fix backfill

The packaged recipes are measured on fixture applications; `pyspector evolve` measures the scanner on real findings
too. Its benchmark is built from Satori: the PySpector findings of the advisories Satori reported and the ones it holds
as verified true positives without an advisory yet, each pinned to the revision it was verified at, split into train
and holdout by repository. It names third-party repositories, so it is
written privately (files 0600) under the git-ignored `corpus/regressions/satori/`.

```bash
pyspector evolve manifest                          # the findings Satori reported and its verified PySpector findings
pyspector evolve manifest --advisories-only        # only the findings of the advisories Satori reported
pyspector evolve audit --config A --config D       # scan, verify and fix every case without and with recipes
pyspector evolve backfill                          # findings without a proven fix: replay, prove, peer-review
pyspector evolve backfill --sync-fixes             # ... and attach each approved fix to its Satori finding
```

`audit` is deterministic (no model is asked) and resumable; a configuration that loses a case the baseline (no
recipes) detects, verifies or fixes is not accepted. `backfill` replays the pinned revision with model fix candidates
allowed (each still proved), has a proven fix peer-reviewed, and only with `--sync-fixes` attaches an approved fix to
the existing finding (`satori-v2 issue <id> import-jsspector-fix`, which checks the verified exploit, the proven diff
and a verdict approving that exact diff); a case already imported is not replayed.

### Scanner self-repair

```bash
pyspector evolve repair --case case-0123456789ab   # one benchmark case the current tree does not verify
pyspector evolve repair --repo owner/repository --push
```

For a real finding the current scanner does not report or cannot reproduce, a Claude agent (Claude Code with Read,
Edit, Write, Grep and Glob only: no shell) edits a git worktree of the checkout; the case's checkout is read-only while
it works. It may change only the scanner (`src/pyspector/_rust_core/src/`, `src/pyspector/rules/`, `tests/unit/`),
never the verifier, the fixer, the CLI or the evolution tooling, and may hardcode nothing of the case. The edit is kept
only if every changed path is allowed, the diff names nothing of the case (repository, revision, finding), the rebuilt
scanner verifies the case, the precision holdout (the safe applications of the bundled benchmark) gets no new
finding, and no unit test that passed fails. Up to three attempts share a 40-minute budget, each told why the previous
one was rejected. A kept repair is committed by a bot identity and cherry-picked onto the checkout's branch; `--push`
pushes it (by default it stays local).

### Scanner additions

- New rules for NoSQL injection (`NOSQL001`), ReDoS (`REDOS001`), XXE (`XXE002`) and Zip Slip (`ZIPSLIP002`), and
  new taint sinks.
- A Rust semantic layer adds source-to-sink provenance and route and authentication inference to each finding.
- A rule catalog records which rules are causal (exploitable through a request), with a coverage check.
- Each finding gets a stable, line-independent `pys1-` id, next to the v1 fingerprint.

### Releases

Releases are tagged `v<PySpector version>-satori`, with `.N` for later releases on the same base. A tag runs the
release gates (unit, integration, corpus, holdout and smoke), then builds the standalone Linux x86-64 binary with
SHA-256 checksums, an SBOM and an attested build provenance (`gh attestation verify`), and publishes them as a GitHub
Release.

### Safety model

* **What runs where:** scanning and discovery are static. Verification, fix proofs and the project's own tests run only
  inside the sandbox (Docker, or a disposable environment you declared). Docker resources are named `pyspector-*` and
  removed afterwards.
* **Privacy:** repository names, paths, routes, payloads, credentials, responses and canaries are private run evidence
  (`--state-dir`); recipes carry vocabulary tokens only, checked by a privacy lint and an anonymiser leak check.
* **Models propose, evidence decides:** payloads, oracles, controls and verdicts are built by the engine, never by a
  model. Model output is validated against what static analysis discovered (routes, input placements, allowlisted
  operators), every exploit or fix a model proposes must pass the same proof, and the controller, not the model, writes
  the evidence. The peer reviewer can approve, hold or reject, never verify. `--local-only` or the `--no-ai-*` flags
  keep a run fully deterministic.
* **Network:** the sandboxed application never reaches the internet. Beyond dependency installation during the image
  build, a run only talks to GitHub (discovery), to Satori's callback service (the public name of an out-of-band
  proof) and, when enabled, to the model endpoint and to Satori for synchronization.
* **Self-modification is impossible by construction:** recipes can only choose and parameterise operators; scanner code
  and compiled operators are human-reviewed; automated pushes are limited to validated recipe files.
