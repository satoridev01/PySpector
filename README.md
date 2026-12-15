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

PySpector reports code where data from a web request can reach something dangerous: a shell command, a SQL query, a
file path, an outgoing HTTP request. A static finding like that is a suspicion. This fork checks each suspicion by
attacking a running copy of the application in a sandbox and, when the attack works, writes a fix and checks that the
fix stops it:

- **It proves findings.** It starts the application in a disposable container, sends a harmless attack request and
  checks that the dangerous call really ran with the attacker's value. The same request with a harmless value must not
  have that effect, and a normal request must still work. Only then is the finding `verified`, with a `curl` command
  that reproduces it.
- **It proves fixes.** For each verified finding it proposes a small patch, applies it to a copy of the project and
  checks that the attack now fails, that normal requests still work and that the project's own tests still pass. You
  get the patch as a diff; your files are never changed.
- **It looks for vulnerabilities in public code.** `pyspector online` analyzes Python repositories recently pushed to
  GitHub whose developers can be contacted privately. An adversarial reviewer checks every result, and the approved
  ones are filed privately in [Satori](https://satori.ci) so that the developers can be told first. Nothing is posted
  in the analyzed repositories.
- **It learns from every proof, under guardrails.** Each successful attack or fix is turned into an anonymous
  *recipe* (no names, paths or payloads) that can help with the next similar finding. A recipe is used by default only after it worked
  on several independent projects, including projects it was not learned from, and it is switched off at its first
  regression.

An AI model can help along the way: suggest a request, draft a fix, review a result. It cannot make anything count: a
vulnerability or a fix is real only when the sandbox shows it. [A first example](#a-first-example) shows the whole
process on a ten-line application; everything else is in [PySpector Online (satori)](#pyspector-online-satori).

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

> This section covers everything the `satori` branch adds to PySpector; [Satori](https://satori.ci) itself is the
> platform where the findings of online runs are filed. All of it is additive: every existing flag, output format and
> v1 JSON field behaves exactly as described above.

| To… | run |
|---|---|
| find out which findings of a project are exploitable, with proven fixes | `pyspector scan PATH -f json -o scan.json --verify --fix` |
| read one finding: its flow, its proof, how to reproduce it, its fix | `pyspector explain pys1-… --report scan.json` |
| learn what a rule detects and how PySpector proves it | `pyspector explain PY103` |
| list the HTTP routes of a project, or export them as OpenAPI 3.1 | `pyspector routes PATH` |
| look for vulnerabilities in recently pushed public repositories | `pyspector online --since 24h` |
| see the recipes PySpector has learned | `pyspector recipes stats` |
| measure the scanner on real findings and repair its blind spots | `pyspector evolve …` |

### A first example

This Flask application passes a query parameter to a shell:

```python
import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    os.system("echo " + host)
    return "ok"
```

With the application in `app/`, next to a `requirements.txt` that says `flask`, scan it and read the finding:

```bash
pyspector scan app -f json -o scan.json --verify --fix
pyspector explain pys1-cedd4e92 --report scan.json
```

```text
pys1-cedd4e92a6dece88  Use of os.system is a command injection risk.
Rule: PY103  Severity: High  CWE-78
Location: /path/to/app/app.py:11
Entry point: GET /ping
Flow: request.args.get("host", "localhost") (http-query) -> os.system
Classification: causal (command-injection)
Exploitation: verified
Reproduction: TARGET_HOST="${TARGET_HOST:-127.0.0.1}"; curl -sS -i -X GET "http://${TARGET_HOST}:8000"'/ping?host=localhost+%3B+id%3B+echo+pysa43f4f772d0296d1+%24%28id%29+%3E+%2Fpyspector-canary%2Fpysa43f4f772d0296d1_cmd.txt'
Fix: proven (shell-free-argument-execution)
--- a/app.py
+++ b/app.py
@@ -1,6 +1,28 @@
 import os
 
 from flask import Flask, request
+import subprocess
+
+
+def _reject_leading_dash(value):
+    """Return ``str(value)``; refuse values a program would parse as an option."""
+    value = str(value)
+    if value.startswith("-"):
+        raise ValueError("refusing command-line argument that starts with '-'")
+    return value
+
+
+def _run_without_shell(argv):
+    """Run argv without a shell; return the wait status of the replaced shell call (127 << 8 if the program is missing)."""
+    import os as _os
+    try:
+        code = subprocess.call(argv)
+    except OSError:
+        code = 127
+    if _os.name == "nt":
+        return code
+    return code << 8 if code >= 0 else -code
+
 
 app = Flask(__name__)
 
@@ -8,5 +30,5 @@
 @app.route("/ping")
 def ping():
     host = request.args.get("host", "localhost")
-    os.system("echo " + host)
+    _run_without_shell(["echo", _reject_leading_dash(host)])
     return "ok"
Remediation: Avoid 'os.system'. Use the 'subprocess' module with command and arguments as a list.
```

That took about two minutes, and no AI model was involved:

1. The static scan saw `host` flow from the request into `os.system` in the handler of `GET /ping`.
2. PySpector built a container image for the application (Python and its requirements), started it, and sent
   `host=localhost ; id; echo <marker> $(id) > <canary file>`. The canary file appeared, written by the application's
   own process, and the shell call at line 11 was observed receiving the marker: the injection is real. The same
   request with a harmless value left no file, and a normal request still got the normal answer.
3. It replaced the shell call with the program run without a shell, refusing values a program would read as an
   option, applied the patch to a copy, rebuilt and restarted the application and checked again: the attack no longer
   works, the normal request still does, and with the patch removed the attack works again.

### Key ideas

- **Source and sink.** A *source* is where untrusted data enters: a query parameter, a form field, a JSON body, a
  header, a cookie, an uploaded file. A *sink* is the dangerous call it reaches: `os.system`, a SQL `execute`, `open`,
  `requests.get`, `pickle.loads`…
- **Causal finding.** A finding whose source is an HTTP request to a route of a supported framework (Flask,
  FastAPI/Starlette, Django and Django REST framework, aiohttp), so that a request can trigger it. Only causal findings
  are attacked. The others are reported as before and never claimed exploitable: `static-only` (embedded secrets, weak
  cryptography, risky settings, vulnerable dependencies…) or `unsupported-framework`.
- **Oracle.** How PySpector tells that an attack worked. Attacks are harmless by design and leave an effect it can
  observe: a file the injected command writes, a request the server makes to PySpector's listener, a computed value in
  the response, a script running in a headless browser, a redirect to PySpector's host, a forged token accepted as
  valid. A status code, an error message or a slow response alone is never proof.
- **Canary.** A random marker created for this run and carried by the attack. Seeing it at the sink and in the effect
  ties the effect to this request.
- **Controls.** The *negative control* repeats the attack with a harmless value and must not produce the effect. The
  *legitimate control* sends a normal request and checks that the application still answers as before. Together they
  rule out effects that would have happened anyway.
- **Outcomes.** `verified`: proven exploitable. `not-reproduced`: the application ran and the attacks were tried,
  without effect. `inconclusive`: the application could not be built, started or reached in time; never a security
  verdict. `skipped`: not attempted on purpose (a filter, the budget, no route, an external service it needs).
  `static-only`, `unsupported-framework`: as above.
- **Proven fix.** A patch that passed six checks: the exploit works on the original code; the patch applies; the
  application builds and its own tests pass; the exploit is blocked; the controls still pass; with the patch removed
  the exploit works again.
- **Recipe.** Anonymous, reusable know-how learned from proofs: which request shape, oracle or fix operator worked for
  a kind of finding. Recipes are data, never code ([how PySpector improves itself](#how-pyspector-improves-itself)).
- **Peer review.** In online runs, an AI reviewer reads the evidence and the fix of each verified finding and decides
  whether it may be reported. It can approve, hold, ask for another fix or reject; it cannot verify anything.
- **Satori.** [satori.ci](https://satori.ci), where the findings of online runs are filed privately so that their
  developers can be told.

### Install

```bash
# from source (compiles the Rust engine; needs Rust and Python 3.9+)
pip install .                          # in a checkout of the satori branch
pip install ".[release]"               # + PyInstaller, to build the standalone binary

# or the standalone Linux x86-64 binary of the latest release (checks its SHA-256 before unpacking)
curl --proto '=https' --tlsv1.2 -fsSL -O \
  https://github.com/satoridev01/PySpector/releases/latest/download/pyspector-x86_64-unknown-linux-gnu.tar.gz
curl --proto '=https' --tlsv1.2 -fsSL -O \
  https://github.com/satoridev01/PySpector/releases/latest/download/pyspector-x86_64-unknown-linux-gnu.tar.gz.sha256
sha256sum -c pyspector-x86_64-unknown-linux-gnu.tar.gz.sha256 && tar -xzf pyspector-x86_64-unknown-linux-gnu.tar.gz
```

`pip install pyspector` installs PySpector's own release from PyPI, without what this section describes. Verification
needs Docker (see [Sandbox](#sandbox)); the optional AI lanes need the `claude` command (Claude Code) on `PATH`. The production Satori playbook
[`code/python/pyspector.yml`](https://github.com/satorici/playbooks/blob/main/code/python/pyspector.yml) installs the
binary this way and runs the scan below.

### Prove and fix the findings of your project

```bash
pyspector scan ./my-app -f json -o scan.json --verify --fix          # Docker sandbox (default)
PYSPECTOR_DISPOSABLE=1 pyspector scan . -f json --verify --fix --runtime local   # only inside a throw-away VM or container
```

For each causal finding, `--verify`:

1. **models the application** without running it: routes, their inputs, authentication and entry points come from the
   framework's own registration code. When a directory holds several applications, each finding is verified on the
   one that serves its route;
2. **builds a sandbox from what the project declares**: its base image or Python version, its requirements, its
   environment files and its Compose services. Databases and caches it needs start next to it from official images,
   and its migrations run. When the start fails on a missing setting, secret, system package, database or module,
   PySpector reads the error and supplies what is missing. When a route needs a signed-in user, a sandbox account is
   created and signed in through the application's own routes;
3. **attacks**, trying up to `--max-attempts` plans (default 4) within `--verify-timeout` seconds (default 120).
   Plans from [recipes](#how-pyspector-improves-itself) come first, then PySpector's native planners: 21 verifiers
   that cover 23 vulnerability families, namely command, code, SQL, NoSQL and ORM injection, server-side template
   injection, SSRF, path traversal, unsafe file operations, symlinks and cookie files, XSS (in a headless browser),
   XXE, insecure deserialization, dynamic imports, dynamic attributes, unsafe format strings, log injection, open
   redirect, JWT forgery, plaintext passwords, ReDoS and Zip Slip.

With `--fix`, each verified finding then gets a fix: recipe fixes first, then 16 deterministic fix operators that
rewrite the code with LibCST. Every candidate has to pass the six checks of a [proven fix](#key-ideas).

`--verify` means `--verify strict`: a finding is `verified` only with a complete causal proof. `--verify lenient`
also accepts a proof whose legitimate control failed. Your files are never modified: a fix is a diff you apply
yourself (`git apply`).

More options: `--runtime docker|local|auto`, `--docker-cpus`, `--docker-memory`, `--pids-limit`,
`--recipes/--no-recipes`, `--corpus DIR`, `--allow-incomplete` (keep going when a sink cannot be instrumented) and
`--events-file FILE` (structured timing events; `PYSPECTOR_VERIFY_PROGRESS=1` streams them to stderr and keeps stdout
a clean report).

**AI lanes** (opt-in for `scan`). `--ai-exploit` asks a model for one bounded alternative attack when the recipe and
native plans did not prove a finding, and for one rescue attempt when the attack reached the sink but its effect was
not seen. `--ai-fix` asks for fix candidates when no deterministic fix is proven. They need the `claude` command;
`--ai-model` (default `claude-sonnet-5-5`) and `--ai-rescue-model` (default `claude-opus-5-5`) choose the models. The
lanes use your Claude login; to use any Anthropic-compatible endpoint instead, set `LLM_API_KEY` and `LLM_BASE_URL` in
the environment, never on the command line. Whatever a model proposes goes through the same proof.

#### Reading the JSON report

The JSON report is version 2 and purely additive: `{"summary": {"issue_count": N}, "issues": [...]}` and every v1 key
of an issue (`rule_id, cwe, description, file_path, line_number, code, severity, remediation`) come first and are
unchanged. The example above, shortened:

```jsonc
{
  "summary": {"issue_count": 1},
  "issues": [{
    "rule_id": "PY103", "cwe": "CWE-78", "file_path": "/path/to/app/app.py", "line_number": 11, "severity": "High",
    "...": "(the other v1 keys)",
    "finding_id": "pys1-cedd4e92a6dece88",              // stable id, independent of line numbers
    "classification": "causal",                          // causal | static-only | unsupported-framework
    "family": "command-injection", "verifier": "command",
    "source": {"kind": "http-query", "name": "host", "expression": "request.args.get(\"host\", \"localhost\")"},
    "sink":   {"call": "os.system", "argument": {"index": 0, "expression": "\"echo \" + host"}},
    "trace":  [{"kind": "source"}, {"kind": "assign"}, {"kind": "sink"}],
    "entry":  {"framework": "flask", "route": {"path": "/ping", "methods": ["GET"], "handler": "ping"}},
    "exploitation": {
      "outcome": "verified",                             // see Outcomes above
      "controls": [{"name": "negative", "kind": "negative", "passed": true, "effect_observed": false},
                   {"name": "legitimate", "kind": "legitimate", "passed": true}],
      "evidence": {"sink":   {"file": "app.py", "line": 11, "matched_planned_sink": true, "carries_canary": true},
                   "oracle": {"kind": "canary-file", "observed": true}}
    },
    "poc": {"command": "TARGET_HOST=...; curl -sS -i -X GET ...", "evidence": "canary-file oracle observed the effect at app.py:11 (os.system); ..."},
    "fix": {
      "outcome": "proven", "operator": "shell-free-argument-execution", "diff": "--- a/app.py\n+++ b/app.py\n...",
      "validation": {"steps": [{"name": "reproduce-original", "passed": true}, {"name": "apply-codemod", "passed": true},
                               {"name": "build-and-tests", "passed": true}, {"name": "exploit-blocked", "passed": true},
                               {"name": "controls-preserved", "passed": true}, {"name": "restore-and-reproduce", "passed": true}]}
    }
  }],
  "schema_version": 2, "scanner": {"name": "pyspector", "version": "0.2.2"},
  "verify": {"mode": "strict", "runtime": "docker", "summary": {"total": 1, "verified": 1, "fixes_proven": 1}},
  "findings": [{"title": "OS command injection in GET /ping", "severity": "critical", "security_severity": "9.3",
                "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "...": "..."}]
}
```

`findings` repeats the issues in the form Satori reads: a title, a CVSS 4.0 vector and score derived from the proof,
and the annotated path from the route to the sink. When the scanned directory is a git checkout, `git.revision`
records the commit.

### Sandbox

| runtime | where the project's code runs | when |
|---|---|---|
| `docker` (default when a Docker daemon is reachable) | containers with a read-only root filesystem, every capability dropped, a non-root user, no Docker socket, no host mounts except a read-only copy of the project, CPU, memory and process limits, and a per-run internal network without internet access | wherever Docker is available |
| `local` (`--runtime local` or `--local`) | processes on the host's loopback interface | **only** in an environment that is already disposable: `PYSPECTOR_DISPOSABLE=1` or inside a container (`/.dockerenv`); elsewhere PySpector refuses |

Finding routes and entry points is always static: no code of the project runs on your machine outside the sandbox.

### Explore a project: routes and explain

```bash
pyspector routes ./my-app                         # method, path, authentication, inputs and handler of every route
pyspector routes ./my-app --json                  # the same, as JSON
pyspector routes ./my-app --openapi -o api.json   # an OpenAPI 3.1 document of them
pyspector explain PY103                           # what a rule detects, whether a request can exploit it, how it is proven and fixed
pyspector explain pys1-cedd4e92 --report scan.json   # one finding of a JSON report, by a prefix of its id or fingerprint
pyspector explain pys1-cedd4e92 ./my-app          # the same, scanning the project again (statically)
pyspector explain --list                          # every rule id
```

For the example application:

```text
$ pyspector routes app
METHOD  PATH   AUTH  INPUTS      HANDLER
GET     /ping  none  query:host  ping (app.py:9)
1 route(s)

$ pyspector explain PY103
PY103  Use of os.system is a command injection risk.
Severity: High  CWE-78
Detected by: taint reaching os.system (argument 0)
Exploitability: a request can trigger it; `scan --verify` proves it with the command verifier (command-injection): request data reaching a shell/process call is observable through a harmless canary-file oracle
Proven fixes (`scan --verify --fix`): shell-free-argument-execution
Remediation: Avoid 'os.system'. Use the 'subprocess' module with command and arguments as a list.
```

The routes come from the same static discovery the verifier attacks: nothing of the project runs. A route that
another application object of the same directory serves is marked as such.

### Look for vulnerabilities in public repositories: `pyspector online`

`pyspector online` runs the whole process by itself, on many repositories at once. Each pass:

1. **finds** Python repositories pushed to GitHub in a time window, leaving out forks and archived repositories;
2. **keeps** the ones whose developers can be contacted privately and that Satori holds no finding for yet;
3. **clones** each one and **scans, verifies and fixes** it as `scan --verify --fix` does, with the AI lanes when
   they are available;
4. has every verified finding **peer-reviewed** (`--peer-review`);
5. **files** the approved findings privately in Satori (`--satori-sync`);
6. **learns** anonymous recipes from each proof.

A pass can last hours or days. It shows a live dashboard, keeps everything it finds in a private state directory and
can be stopped and resumed at any time.

```bash
pyspector online --preflight                 # check Docker, git, disk, the GitHub token, the claude CLI and Satori
pyspector online --estimate                  # how long the queue will take, from past runs (no network)
pyspector online --since 24h --min-stars 5 --limit 50 --run-minutes 120
pyspector online --since 30d --peer-review --satori-sync   # review every result, file the approved ones in Satori
pyspector online                             # the same command again resumes: finished repositories are skipped
pyspector online --watch                     # open the dashboard of a pass that is already running
pyspector online --show sql                  # the verified findings whose rule, id, path or family matches "sql":
                                             # the exploit's real output, the proven fix, the review, the Satori issue
```

**What it needs.** Docker; a GitHub token in `GITHUB_TOKEN` or `GH_TOKEN` (discovery and, above all, the contact
check: without a token the preflight fails unless `--analyze-uncontactable` or `--local-only` is given); the `claude`
command for the AI lanes and the peer review; and the `satori-v2` command with a Satori profile for `--satori-sync`.
`--preflight` checks all of them, and every pass runs the same checks first (`--skip-preflight` skips them).

**Which repositories.**

- *Discovery*: repositories pushed in the window `--since` (default `24h`; also a date) to `--until`, with
  `--min-stars`, `--limit`, `--language` (default `Python`) and `--max-size-kb` (default 100 MiB, checked again after
  cloning). The window is split by push date to get past GitHub's limit of 1,000 results per search, and the parts
  already covered are remembered. `--repos FILE` replaces discovery with a list of repositories or local paths.
- *Only if the developers can be told privately*: GitHub's private vulnerability reporting, an email address in a
  security policy (`SECURITY.md`, `security.txt`), in packaging metadata, contact files or the README/CONTRIBUTING, the
  owner's public email or profile README, or a LinkedIn profile the owner lists on GitHub. `--analyze-uncontactable`
  analyzes the others too.
- *Not twice*: with `--satori-sync`, repositories Satori already holds an issue or an advisory for are skipped. The
  list is read before the first repository (a pass whose listing fails does not start) and again every 30 minutes, and
  a repository filed during the pass joins it at once. `--analyze-reported` analyzes them anyway.
- *Focus*: projects that declare heavy machine-learning dependencies, intentionally vulnerable projects and low-value
  families (file operations, dynamic attributes, ORM, …) are skipped by default (`--verify-heavy-ml`,
  `--verify-intentionally-vulnerable`, `--verify-all-families`).

**How much at once.** `--concurrency` sets the number of repositories processed in parallel; by default it is derived
from the machine, using up to `--utilization` (0.8) of its CPUs and memory, and a live governor watches CPU, memory and
disk. Repositories run in two pools: the AI pool (`--parallel-ai`, 2 workers by default, the only ones with the AI
exploit lanes) and the deterministic pool (`--parallel-no-ai`). Each sandbox gets `--docker-cpus` (1),
`--docker-memory` (2g) and `--pids-limit` (512).

**Budgets.** Per repository: `--verify-timeout` (900 s for the whole verification; in `scan` the same option is
per finding), `--fix-timeout` (1200 s), `--build-timeout` (600 s), `--clone-timeout` (120 s) and `--repo-attempts`;
per finding: `--max-attempts`. With `--run-minutes`, no new repository starts during the last `--run-drain-minutes`
(15), so the work in flight can finish its verification, fix, review and filing.

**Watching and stopping.** The dashboard shows the progress of each pool, verified and fixed issues per hour, the
peer-review decisions and the Satori filings, why findings ended `inconclusive`, the bottleneck, the active jobs, and
the recipes: the corpus by kind and maturity, what changed since the pass started, how many findings used a recipe and
how many proofs and fixes a recipe enabled. Keys: `q` stops safely, `+`/`-` change the number of jobs by hand and `a`
gives it back to the governor; with `--watch`, `q` only closes the view and `s` stops the pass. `--no-tui` prints
plain logs instead. A pass also stops on SIGINT/SIGTERM or when a `stop.flag` file appears in the state directory;
interrupted work goes back to the queue and the next pass resumes it.

**The state directory** (`--state-dir`, default `runs/pyspector-online`) holds the queue, the events, the summary and,
per repository, the v2 report with the exploit evidence, the contact channels and the review. It names the analyzed
repositories, so it stays private. Two passes cannot share it: the second one exits with code 3.

**AI lanes.** When the `claude` command is available, the exploit lanes, the fix lane and the peer review are on.
`--no-ai-exploit`, `--no-ai-fix` and `--no-peer-review` turn them off one by one; `--local-only` turns off everything
remote (GitHub, network clones, pushes, models). `--ai-model`, `--ai-rescue-model` and `--peer-review-model` (default
`claude-opus-5-5`) choose the models. A usage limit pauses the model calls until it resets; an HTTP 402 (no budget or
credit left) stops them for the rest of the pass, which ends with its deterministic results.

Other options: `--dry-run` (discover and queue only), `--no-resume` (archive the queue and start over), `--no-fix`,
`--no-recipes`, `--no-evolve`, `--corpus DIR`, `--include-candidates`, `--publish`, `--satori-profile`, `--json` (one
machine-readable document instead of the dashboard). `pyspector online --help` lists them all.

### Peer review and Satori

- **Peer review** (`--peer-review`). A restricted reviewer model (no tools, a fixed JSON answer) receives the evidence
  and the fix of each verified finding and returns one decision: `publish_fixed`, `publish_unfixed`, `retry_fix`,
  `hold_inconclusive` or `delete_false_positive`. On `retry_fix`, when the AI fix lane is on, PySpector looks for
  another fix with the reviewer's objections, up to three times; an exploit the reviewer keeps confirming is then
  reported without a fix rather than held forever. A false positive or a rejected fix quarantines the recipes that
  produced it. Earlier verdicts on the same finding are kept in `~/.cache/pyspector/peer-precedents.json` and shown
  to the reviewer.
- **Filing in Satori** (`--satori-sync`). Only findings approved for publication are filed, as private Satori
  executions: one per repository, revision and evidence, so a finding is never filed twice. They are confirmed as true
  positives, and the repository's contact channels travel with them so that a person can tell the developers. Each
  finding carries PySpector's own CVSS 4.0 vector, derived from what the proof showed: a network attack through the
  application's route, privileges only when the sandbox user was needed, user interaction for the classes that act in
  a victim's browser, and the class's impact narrowed to what was proven. An authorization or billing error stops the
  remaining filings of the pass.
- PySpector contacts no one and opens no issues or pull requests in the analyzed repositories.

### How PySpector improves itself

Every proof teaches PySpector something it can reuse. What it learns is kept as *recipes*, in three corpora:

- **Exploit recipes** choose how to attack a kind of finding: which allowlisted request operators and which oracle.
  The routes and values always come from the project being verified.
- **Fix recipes** choose one of the 16 fix operators, with typed parameters, for a kind of finding.
- **Detection recipes** add reviewed taint sources, sinks and sanitizers to the static analysis. One is proposed only
  when a proof shows that the scanner was missing one.

For example, this exploit recipe was learned online and is now used by every scan. For an SSRF in a Flask route,
where a query parameter flows straight into an HTTP client, it proves the finding with an HTTP callback:

```json
{
  "kind": "exploit", "maturity": "stable", "operators": ["select-oracle-family"], "oracle_family": "http-callback",
  "applicability": {"class": "ssrf", "framework": "flask", "entry_shape": "query-field", "source_kind": "http-query",
                    "flow_shape": "direct", "sink_family": "http-client"},
  "evidence": {"positive_passes": 5, "independent_repositories": 4, "holdout_positive_passes": 3},
  "gates": {"peer_reviewed": true, "holdout_passed": true, "positive_fixtures": 1, "negative_fixtures": 1}
}
```

Recipes are data, never code: a closed JSON Schema and a semantic validator check them, and a recipe's id is a hash
of its content. They cannot contain repository names, revisions, paths, routes, payloads, credentials, responses,
emails or canaries. A privacy lint and the anonymiser's leak check enforce it; the exact evidence stays private in the
run's state directory.

**From hint to default.** A recipe starts as `guidance`, a hint that is never executed. It becomes `candidate`
(executed only in trusted evolution runs, with `--include-candidates`) once it validates, is privacy-clean, states
when it applies and when it does not, has passed a positive and a negative fixture, holds a causal proof and carries a
review attestation bound to its SHA-256. The attestation comes from deterministic checks without any model, optionally
HMAC-signed with `PYSPECTOR_ATTEST_KEY`. It becomes `stable`, used by every scan, after at least two passes on
structurally different repositories, including one *holdout* repository: repositories are split into train and
holdout by a salted hash, so a recipe is always tested on code it was not learned from. Maturity moves one level at a
time and is recomputed from the evidence, never trusted from the file.

**What switches a recipe off.** A false match, a regression, an unsafe event, or a false positive or rejected fix in
peer review quarantines the recipe, for good. And every use must still prove the vulnerability, with its controls, on
the new code: a recipe can make PySpector faster or let it prove more, never make it claim more.

**Learning online.** `pyspector online` turns each proof into recipe evidence; a single observation only makes
guidance. Learning needs a writable corpus: `--corpus DIR`, `PYSPECTOR_CORPUS_DIR`, or the packaged corpus of a git
checkout. From a pip installation or the release binary, recipes are used but nothing is learned. `--no-evolve` uses
recipes without learning, and `--publish` (opt-in) commits and pushes the validated recipe files. The recipes learned
this way ship with the package and the release binary; `--no-recipes` turns them off and `--corpus DIR` chooses
another corpus.

```bash
pyspector recipes stats                      # counts by kind and maturity
pyspector recipes validate                   # schema, privacy, canonical ids, manifest
pyspector recipes lint DIR                   # privacy lint
pyspector recipes show ID                    # one recipe with its evidence (an id prefix of 4+ characters works)
pyspector recipes stage|review|promote|publish ...   # the promotion workflow (publish is a dry run by default)
```

Automated publishing may only change the corpus manifest and the recipe files under `src/pyspector/corpus/`, only on
the `satori` branch of satoridev01/PySpector, with a lease on the branch, a local lock and the attestation verified
again.

**Measured, not assumed.** A benchmark of small fixture applications, vulnerable and safe, split into train and
holdout, runs the same scan, verify and fix pipeline under five configurations with the same attempt budget: A, no
recipes; B, exploit recipes only; C, fix recipes only; D, exploit and fix recipes; E, every kind, detection included.
Every release must pass its holdout gate, which fails on a drop in static recall, a false-positive publication, a
regression or no gain from the recipes.

### Learning from real findings: `pyspector evolve`

The fixture benchmark is small and synthetic; `pyspector evolve` also measures the scanner on real vulnerabilities
and helps it close its blind spots. Its benchmark is built from Satori: the PySpector findings of the advisories Satori
published and the ones it holds as verified true positives, each pinned to the revision it was verified at and split
into train and holdout by repository. It names real repositories, so it is written privately (files readable only by
you) under the git-ignored `corpus/regressions/satori/`. It needs the `satori-v2` command.

```bash
pyspector evolve manifest                          # build the benchmark from Satori
pyspector evolve manifest --advisories-only        # only the findings of published advisories
pyspector evolve audit --config A --config D       # scan, verify and fix every case without and with recipes
pyspector evolve backfill                          # findings without a proven fix: replay, prove, peer-review
pyspector evolve backfill --sync-fixes             # ... and attach each approved fix to its finding in Satori
pyspector evolve repair --case case-0123456789ab   # let an agent repair a case the scanner misses
```

- **`audit`** replays each case at its pinned revision under the [configurations](#how-pyspector-improves-itself) you
  name. It asks no model and can be resumed. A configuration that loses a case the baseline (A) detects, verifies or
  fixes is not accepted.
- **`backfill`** replays the findings that were filed without a proven fix, with AI fix candidates allowed (each one
  still proven), and has a proven fix peer-reviewed. Only with `--sync-fixes` is an approved fix attached to the
  existing finding in Satori, after Satori checks the verified exploit, the proven diff and a verdict approving that
  exact diff. A case already updated is not replayed.
- **`repair`** handles a real finding the current scanner does not report or cannot reproduce. A Claude agent
  (Claude Code with Read, Edit, Write, Grep and Glob, and no shell) edits a git worktree of your checkout, while the
  case's own checkout is read-only. It may change only the scanner (`src/pyspector/_rust_core/src/`,
  `src/pyspector/rules/`, `tests/unit/`), never the verifier, the fixer, the CLI or the evolution tooling, and may
  hardcode nothing of the case. The change is kept only if every changed path is allowed, the diff names nothing of
  the case, the rebuilt scanner verifies the case, the safe applications of the fixture benchmark get no new finding,
  and no unit test that passed fails. Up to three attempts (`--attempts`) share a 40-minute budget (`--budget`), each
  told why the previous one was rejected. A kept repair is committed by a bot identity and cherry-picked onto your
  branch, where you can review it like any other commit; it stays local unless you pass `--push`, which pushes your
  branch.

### What else the scanner gained

- Rules for NoSQL injection (`NOSQL001`), ReDoS (`REDOS001`), XXE (`XXE002`) and Zip Slip (`ZIPSLIP002`), and new
  taint sinks.
- A semantic layer in the Rust engine that adds the source-to-sink path and the route and authentication of each
  finding.
- A rule catalog that records which rules a request can exploit, with a coverage check.
- A stable `pys1-` id for each finding that does not change when lines move, next to the v1 fingerprint.
- `scan --json` writes only the JSON report to stdout, for tools that read it.

### Using it in CI

Run the same command on a runner with Docker:

```bash
pyspector scan . -f json -o scan.json --verify --fix
jq -r '.issues[] | select(.exploitation.outcome == "verified") | "\(.finding_id) \(.rule_id) \(.file_path):\(.line_number)"' scan.json
jq -r '.issues[] | select(.fix.outcome == "proven") | .fix.diff' scan.json > proven-fixes.diff
```

`scan` exits with code 3 when the verification infrastructure failed (for example, Docker is unavailable): that is
not a security result. With `-f sarif`, each result carries its verification and fix in `properties.pyspector`.

### Releases

A release is tagged with PySpector's own release tag for the version in the code plus `-satori` (for example
`v0.2.2-beta-satori`), then `-satori.2`, `-satori.3`… for later releases on the same version, and only from a commit
of the `satori` branch. The tag runs the release gates (unit, integration, corpus, holdout and smoke tests), builds
the standalone Linux x86-64 binary, and publishes it as a GitHub Release with SHA-256 checksums, a CycloneDX SBOM and a
build provenance you can check with `gh attestation verify`. The binary unpacks to
`pyspector-<version>-x86_64-unknown-linux-gnu/pyspector` and has `--version` and `--self-test`; it still needs Docker
to verify.

### Safety model

- **What runs where.** Scanning, route discovery and repository discovery are static. Verification, fix proofs and
  the project's own tests run only in the sandbox: Docker, or an environment you declared disposable. The `local`
  runtime is not isolated from the host's files or network, and with `--runtime auto` PySpector falls back to it when
  Docker is unreachable and the environment counts as disposable (for example, inside a CI job container).
- **Docker.** Containers and networks are named `pyspector-*` and removed after each run; project images are kept as a
  cache, and `pyspector online` removes the ones older than an hour.
- **Network.** In Docker, the application runs on an internal network without internet access; requests to it come
  from an oracle container on the same network, never from the host. Beyond that, a run talks to package registries
  and image registries (building the images), to GitHub (discovery, contact channels, clones) and, when enabled, to
  the model endpoint, to Satori (filing) and to Satori's callback service, which gives out-of-band proofs a public
  host name when the run files in Satori (or when `PYSPECTOR_VERIFY_CALLBACK_URL` names one).
- **Privacy.** Repository names, paths, routes, payloads, credentials, responses and canaries are private run evidence
  in the state directory. Recipes carry vocabulary tokens only, checked by a privacy lint and an anonymiser leak check.
- **Models propose, evidence decides.** Payloads, oracles, controls and verdicts are built by the engine, never by a
  model. What a model proposes is checked against what the static analysis found (routes, input placements,
  allowlisted operators) and must pass the same proof, and PySpector, not the model, writes the evidence. The peer
  reviewer can approve, hold or reject, never verify. `--local-only`, or the three `--no-ai-exploit`, `--no-ai-fix`
  and `--no-peer-review` flags, keep a run free of models.
- **What can change PySpector itself.** Recipes only choose and parameterize allowlisted operators; they cannot add
  code. `--publish` pushes only validated recipe files. `evolve repair` is the one path where a model edits code: only
  the scanner's rules, engine and tests, behind the gates described above, as a commit you can review, and pushed only
  with `--push`.

### Reference

**Prerequisites by feature.** Verification: Docker (or a disposable environment for `--runtime local`; XSS checks
there need the `.[browser]` extra, Playwright). AI lanes, peer review and `evolve repair`: the `claude` command.
`pyspector online`: a GitHub token. Filing in Satori and `pyspector evolve manifest|backfill`: the `satori-v2` command
and a Satori profile (`--satori-profile` or `SATORI_PROFILE`).

**Environment variables.**

| variable | effect |
|---|---|
| `PYSPECTOR_DISPOSABLE=1` | declares the environment disposable, allowing `--runtime local` |
| `PYSPECTOR_VERIFY_PROGRESS=1` | streams verification events to stderr |
| `PYSPECTOR_VERIFY_BUILD_TIMEOUT`, `PYSPECTOR_VERIFY_START_TIMEOUT`, `PYSPECTOR_VERIFY_REQUEST_TIMEOUT` | image build (600 s), application start (90 s) and request (20 s) timeouts, which have no `scan` option |
| `PYSPECTOR_CORPUS_DIR` | the recipe corpus to use (and learn into) instead of the packaged one |
| `PYSPECTOR_XSS_BROWSER=off` | skips the headless-browser checks of XSS |
| `PYSPECTOR_VERIFY_CALLBACK_URL` | a callback host registered beforehand, for out-of-band proofs outside online runs |
| `PYSPECTOR_ATTEST_KEY`, `PYSPECTOR_ATTEST_KEY_FILE` | HMAC key that signs recipe review attestations |
| `GITHUB_TOKEN`, `GH_TOKEN` | GitHub token of `pyspector online` |
| `SATORI_PROFILE` | Satori credential profile of `--satori-sync` |
| `LLM_API_KEY`, `LLM_BASE_URL` | an Anthropic-compatible endpoint for the model lanes instead of your Claude login |

**For developers.** `python -m pyspector.evolve.experiment` runs the fixture benchmark (configurations A to E,
`--gate` for the release gate), and `scripts/release/gates.py --strict` runs the release gates locally.
