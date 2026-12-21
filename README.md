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
2. **Call Graph Construction:** PySpector builds a project-wide map of function definitions, and call sites to enable cross-file analysis. Each call is linked only to the functions it can run:
   - `f(...)`: the `f` its scope defines, or the one its module imports from the project (module aliases, star imports and re-exports included).
   - `C(...)` with `C` a class of the project: its `__init__`, which receives the call's arguments.
   - A method: as the class of its receiver resolves it, together with the overrides in that class's subclasses. The receiver can be `self`, `super()`, a local or a class attribute bound to `C(...)`, what a function of the project returns, or a parameter that every call of its function passes the same kind of object.
   - On Odoo, a method of records: those of the model its receiver names (`env['model']`, also through `sudo()`, `browse(...)`, `search(...)`, ...). That means every class that extends the model, the models it inherits (`_inherit`), the models that inherit it under another name, and `base`. The receiver can also be a relational field of records (`self.partner_id`, declared `fields.Many2one('res.partner')`), `env[self._name]` (the records' own model) or `env.website` (the current website).
   - A builtin, a library call, or a method of an object whose class the code does not name links to nothing.

   An argument reaches the parameter Python binds it to, by position or by name (`helper(path=value)`). An attribute a method sets on `self` is read by the methods of the classes the same object can be: the class, its bases and subclasses in any file, and on Odoo every class of the model.

   Two functions that only share a name never exchange taint, request data passed inline (`helper(request.args.get("x"))`) reaches the helper, and repeated scans of the same code give the same findings. A function's summary says what it returns from its own sources and which of its arguments it returns, so a call's result carries the taint of that call's own arguments only: one caller passing request data to a helper (or to an override of the ORM's `search`) does not taint the helper's other callers.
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
| fail a commit or a CI job when a finding is at or above a severity | `pyspector scan PATH --fail-on HIGH` |
| read one finding: its flow, its proof, how to reproduce it, its fix | `pyspector explain pys1-… --report scan.json` |
| learn what a rule detects and how PySpector proves it | `pyspector explain PY103` |
| list the HTTP routes, MCP tools and Socket.IO events of a project, or export the routes as OpenAPI 3.1 | `pyspector routes PATH` |
| look for vulnerabilities in recently pushed public repositories | `pyspector online --since 24h` |
| see the recipes PySpector has learned | `pyspector recipes stats` |
| measure the scanner on real findings, gate recipe changes and repair blind spots | `pyspector evolve …` |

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
   works, the normal request still does, with the patch removed the attack works again, and with the patch applied
   once more it is blocked again.

### Key ideas

- **Source and sink.** A *source* is where untrusted data enters: a query parameter, a form field, a JSON body, a
  header, a cookie, an uploaded file. A *sink* is the dangerous call it reaches: `os.system`, a SQL `execute`, `open`,
  `requests.get`, `pickle.loads`…
- **Causal finding.** A finding whose source a client controls, so that a request can trigger it: an HTTP request to
  a route of a supported framework (Flask, FastAPI/Starlette, Django and Django REST framework, aiohttp), the arguments
  of a tool of an MCP server, the data of a Socket.IO event ([beyond HTTP
  routes](#beyond-http-routes-mcp-tools-and-socketio-events)), or the search domain an Odoo model receives over
  JSON-RPC ([Odoo](#odoo-a-search-domain-evaluated-as-superuser)). Only causal findings are attacked. The others are
  reported as before and never claimed exploitable: `static-only` (embedded secrets, weak cryptography, risky
  settings, vulnerable dependencies…) or `unsupported-framework`.
- **Oracle.** How PySpector tells that an attack worked. Attacks are harmless by design and leave an effect it can
  observe: a file the injected command writes, a request the server makes to PySpector's listener, a computed value in
  the response, a script running in a headless browser, a redirect to PySpector's host, a forged token accepted as
  valid. A status code, an error message or a slow response alone is never proof.
- **Canary.** A random marker created for this run and carried by the attack. Seeing it at the sink and in the effect
  ties the effect to this request.
- **Controls.** The *negative control* repeats the attack with a harmless value and must not produce the effect. The
  *legitimate control* sends a normal request and checks that the application still answers as before. Together they
  rule out effects that would have happened anyway.
- **Outcomes.** `verified`: proven exploitable. `not-reproduced`: the application ran and every planned attack was
  tried, without effect. `inconclusive`: the application could not be built, started or reached in time; never a
  security verdict. `skipped`: not attempted, or not attempted in full, on purpose: a filter, no route, an external
  service it needs, or a [time budget](#time-budgets) that stopped the attacks before all of them ran (the reason
  names the budget). `static-only`, `unsupported-framework`: as above.
- **Proven fix.** A patch that passed six checks: the exploit works on the original code; the patch applies; the
  application builds and its own tests pass; the exploit is blocked; the controls still pass; with the patch removed
  the exploit works again, and with the patch applied again it is blocked again. For path traversal, SSRF and open
  redirect, the exploit is also sent in the [other ways the same attack can be
  written](#other-spellings-of-the-attack), and the patch must block every one that works on the original code.
- **Recipe.** Anonymous, reusable know-how learned from proofs: which request shape, oracle or fix operator worked for
  a kind of finding (or, as a hint only, which kind of change a proven fix made). Recipes are data, never code ([how
  PySpector improves itself](#how-pyspector-improves-itself)).
- **Peer review.** In online runs, an AI reviewer reads the evidence and the fix of each verified finding and decides
  whether it may be reported. It can approve, hold, ask for another fix or reject; it cannot verify anything.
- **Satori.** [satori.ci](https://satori.ci), where the findings of online runs are filed privately so that their
  developers can be told.

### Install

```bash
# from source (compiles the Rust engine; needs Rust and Python 3.9+)
pip install .                          # in a checkout of the satori branch
pip install ".[release]"               # + PyInstaller, to build the standalone binary

# or the standalone Linux binary of the latest release (checks its SHA-256 before unpacking): x86-64 or ARM64
TARGET=x86_64-unknown-linux-gnu        # aarch64-unknown-linux-gnu on ARM64
curl --proto '=https' --tlsv1.2 -fsSL -O \
  "https://github.com/satoridev01/PySpector/releases/latest/download/pyspector-$TARGET.tar.gz"
curl --proto '=https' --tlsv1.2 -fsSL -O \
  "https://github.com/satoridev01/PySpector/releases/latest/download/pyspector-$TARGET.tar.gz.sha256"
sha256sum -c "pyspector-$TARGET.tar.gz.sha256" && tar -xzf "pyspector-$TARGET.tar.gz"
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
3. **attacks**, trying up to `--max-attempts` plans (default 4) within the finding's [time budget](#time-budgets).
   Plans from [recipes](#how-pyspector-improves-itself) come first, then PySpector's native planners: 24 verifiers
   that cover 26 vulnerability families, namely command, code, SQL, NoSQL and ORM injection, server-side template
   injection, SSRF, path traversal, unsafe file operations, symlinks and cookie files, XSS (in a headless browser),
   XXE, insecure deserialization, dynamic imports, dynamic attributes, unsafe format strings, log injection, open
   redirect, JWT forgery, plaintext passwords, ReDoS, Zip Slip, CORS grants with credentials, uploads served back as
   pages and mass assignment ([the last three](#cors-uploads-and-mass-assignment)).

With `--fix`, each verified finding then gets a fix: recipe fixes first, then 17 deterministic fix operators that
rewrite the code with LibCST. Every candidate has to pass the six checks of a [proven fix](#key-ideas). Six families
have no deterministic operator, because no general rewrite keeps what each application needs: ReDoS, NoSQL injection,
JWT forgery, Zip Slip, CORS grants and served uploads. Their fixes come from the AI fix lane alone (`--ai-fix`) and
pass the same proof.

`--verify` means `--verify strict`: a finding is `verified` only with a complete causal proof. `--verify lenient`
also accepts a proof whose legitimate control failed. Your files are never modified: a fix is a diff you apply
yourself (`git apply`).

The console and HTML reports print, below each verified finding, how it was proven: the outcome, the reproduction
command, one line of evidence and the fix, with its diff when it was proven. A diff longer than 120 lines is cut
there, with a note; the JSON report and `pyspector explain` have all of it. A finding that was not verified reads as
before.

More options: `--runtime docker|local|auto`, `--docker-cpus`, `--docker-memory`, `--pids-limit`,
`--recipes/--no-recipes`, `--corpus DIR`, `--allow-incomplete` (keep going when a sink cannot be instrumented),
`--verify-candidate-hard-timeout` ([time budgets](#time-budgets)), `--fail-on SEVERITY` ([using it in
CI](#using-it-in-ci)) and `--events-file FILE` (structured timing events; `PYSPECTOR_VERIFY_PROGRESS=1` streams them
to stderr and keeps stdout a clean report).

**AI lanes** (opt-in for `scan`). `--ai-exploit` asks a model for one bounded alternative attack when the recipe and
native plans did not prove a finding, and for one rescue attempt when the attack reached the sink but its effect was
not seen. When the application answered each of the alternative's shapes without reaching the sink (a refusal, a
record that was not found), that lane is asked once more, shown its suggestions and what the application answered to
each, if at least 60 seconds are left before the limit of a finding with no sink signal; a budget that stops those
extra tries changes no verdict. `--ai-fix` asks for fix candidates when no deterministic fix is proven. They need the `claude` command;
`--ai-model` (default `claude-sonnet-5-5`) and `--ai-rescue-model` (default `claude-opus-5-5`) choose the models. The
lanes use your Claude login; to use any Anthropic-compatible endpoint instead, set `LLM_API_KEY` and `LLM_BASE_URL` in
the environment, never on the command line. Whatever a model proposes goes through the same proof. When a handler
reads the attacker-controlled input as structured JSON (a list of messages, an object with fields), the model may give
that structure with a `{{PAYLOAD}}` placeholder where the verifier's value goes; the verifier still supplies the value.
When the handler refuses the attacker until an administrator grants it an access the application itself offers (a
group of the install, an API-key record, a session it saves into), the model may name those preconditions, and a
record may hold the data the sink needs stored first (a history the handler merges the input into). The adapter sets
them up as the application's administrator before the attack and states them in the plan, the reproduction and the
report; a record the application lets only its owner create (a record rule refuses the administrator) is created by the
attacker itself, after its sign-in, and one the addon allows once per user that the attacker already has is reused.
A request names a record a precondition created by the id the setup's own `create` answers, so a replay in a fresh
sandbox (a fix proof's) and the reproduction script (`SESSION_ID=$(curl ... | sed ...)`) name the record they
created. What the administrator granted or created for the attacker stays in the sandbox's database, so every later
plan for that attacker sends those steps too (another finding's hint may rely on them without asking): each plan's
setup holds everything its exploit relies on. Odoo is the framework that supports it: only groups and models of the install's
own addons (outside the official image), never a group that makes the attacker an administrator (`base.group_system`,
`base.group_erp_manager`, checked after granting); the model sees the install's groups and models with their stored
fields, read from the running registry once per server (the finding's own addon's models first, then the install's
other models by name), and what each failed attempt was answered.

**ReDoS beyond nested repeats.** A pattern with nested repeats, alternations in a repeat or adjacent unbounded repeats
is calibrated against strings of at most 2,000 characters, which fit a query string. A single unbounded repeat that a
scanning method (`search`, `sub`, `findall`, ...) retries from every position, such as `re.sub(r'<[^>]+>', '', text)`
on a long run of `<`, costs quadratic time: when the route carries a request body, it is calibrated against strings of
up to 200,000 characters, sent in the body. A pattern is measured once per process, and every plan built for it (the
native ones, each AI suggestion's) reuses that measurement with its own canary. The reproduction writes such a run as
`"$(repeat '<' 94000)"` and defines
`repeat` (POSIX `sh` and `awk`) first, so the command stays short and still sends the exact body.

#### Time budgets

A finding's attack clock starts when its application is ready to serve it: building and starting the application
never count. Then the time follows what the attempts show:

- The recipe and native plans get `--verify-timeout` seconds (default 120). Each AI lane then gets a budget of its
  own (120 seconds).
- The first attempt that reaches the planned sink without completing the proof (the dangerous call ran, with or
  without this run's canary) extends the running budget once, to two budgets after that attempt. A finding that came
  close gets more time.
- While no attempt has reached the sink, no plan starts and no AI lane is asked later than
  `--verify-candidate-hard-timeout` seconds after the application was ready (default 180; also
  `PYSPECTOR_VERIFY_CANDIDATE_HARD_TIMEOUT`). A finding that shows nothing stops early.

When a budget stops a finding's plans before all of them ran, a result that would have been `not-reproduced` becomes
`skipped`, with a reason that names the budget (a verified or inconclusive result stays as it is): `not-reproduced`
means that every plan ran. The finding's `exploitation.timing` records when the first sink signal
came (`signal_s`), the deadline it extended to (`extended_s`) and when a budget first stopped a plan (`cut_s`), in
seconds after the application was ready. The events `verify.budget.extended` and `verify.budget.cut` record each
decision.

#### Other spellings of the attack

A fix often blocks only the spelling of the attack that reproduced: it rejects `..` while an absolute path still reads
the same file, rejects `//` while `https://` still leaves the site, or refuses the callback's name while its private
address still answers. So, for three families, the fix proof also replays the verified attack written the other ways
PySpector knows, each one judged by the same oracle:

| family | the other spellings replayed |
|---|---|
| path traversal (and the file reads of unsafe file operations) | an absolute path, `../`, `....//`, `..%2f` |
| SSRF | user information before the host (`trusted@host`); an IPv4 host as one decimal or hexadecimal number; in Docker, also the oracle's private IP address (written plainly, in decimal and in hexadecimal) and `rebind.callback.satori.ci`, a public-looking name that the sandbox network's own DNS resolves to the oracle (DNS rebinding) |
| open redirect | `//host`, `/\host`, `https://host`, `http://host`, `/.//host` and user information before the host (when the attacker writes only the host: the plain host and the user-information form) |

Every spelling that works on the original code must be blocked on the patched code. When one still works, the fix is
not proven, and the reason says which spelling got through and what a complete fix does; the AI fix lane and the peer
reviewer read it. A spelling that cannot be checked on the patched code also leaves the fix unproven. After the
restore-and-reproduce check, the fix is applied again and must block the exploit again, so what blocked it is the
change and not something the earlier requests left behind. The six checks keep their names: the spellings are
recorded in the `data` of checks 1, 4 and 6 (`variants`, `variant`, `reapplied`), and each replay emits a
`verify.replay.variants` event. The open-redirect oracle reads `/\host` as a browser does, as `//host`.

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
  "schema_version": 2, "tool": {"name": "pyspector", "version": "0.2.2-beta-satori.7"},
  "scanner": {"name": "pyspector", "version": "0.2.2-beta-satori.7"},
  "verify": {"mode": "strict", "runtime": "docker", "summary": {"total": 1, "verified": 1, "fixes_proven": 1}},
  "findings": [{"title": "OS command injection in GET /ping", "severity": "critical", "security_severity": "9.3",
                "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "...": "..."}]
}
```

`tool` names PySpector and its release, and `findings` repeats the issues in the form Satori reads: a title, a CVSS
4.0 vector and score derived from the proof, and the annotated path from the route to the sink. Satori recognizes the
report by those two, whatever the command that printed it, and files each finding under `tool.name`. When the scanned directory is a git checkout, `git.revision`
records the commit.

Other fields appear when they apply: `exploitation.timing` with `signal_s`, `extended_s` and `cut_s` ([time
budgets](#time-budgets)); `entry.mcp` and `exploitation.mcp` for a finding in an MCP tool; `entry.odoo` and
`exploitation.odoo` for a finding in an Odoo model's search; the spellings each check
replayed (`variants`, `variant`) and the second application of the fix (`reapplied`) in the `data` of
`fix.validation.steps`; and, for a fix that a model wrote, `fix.ai` (`recognized` names the operator that writes the
same code).

### Beyond HTTP routes: MCP tools and Socket.IO events

**MCP servers.** The tools of a Model Context Protocol server take their arguments from the client that calls them,
and through it from whatever text the client's model read. PySpector treats those arguments as attacker input, of
source kind `mcp`:

- *What is found.* Servers built with FastMCP (the MCP SDK's `mcp.server.fastmcp` or the `fastmcp` package) or with
  the SDK's low-level `Server`, recognized through the module's imports, also when the tools are registered on a
  server imported from another module. The arguments of a `@server.tool()` function and of the low-level
  `@server.call_tool()` handler are sources. The `Context` that FastMCP injects and arguments typed as numbers, dates
  or UUIDs are not, because the server checks them before the tool runs. The descriptor and the JSON report name the
  server and the tool in `entry.mcp`.
- *How it is attacked.* A server that the project runs over Streamable HTTP starts with the project's own program,
  with uvicorn bound to the sandbox. A server that speaks only stdio starts behind a small bridge (`_mcp_bridge.py`)
  that tries the commands that may start it (the declared ones, console scripts, the `__main__` script…) until one
  answers `initialize`, and serves it on the sandbox's internal network. `initialize` and `tools/list` give each
  tool's input schema; the exploit is a `tools/call` with the payload in the tainted argument and every other required
  argument filled from the schema, and the usual oracles judge the effect. `exploitation.mcp` records the tool and the
  transport. The reproduction is the request sequence a client sends or, for a stdio server, a script that starts it
  with the SDK's own client.
- *How it is rated.* A tool reached only over stdio can be called only by the local client that starts the server, so
  its CVSS 4.0 vector has `AV:L/AT:P/PR:L/UI:A`: Medium at most.
- *Starting it.* A server written for version 1 of the SDK that gets `mcp` 2.x from an open version range is started
  again with `mcp<2`, the pin that the SDK's own error message names.
- *Not covered yet.* Servers that serve only the legacy SSE transport, a low-level server mounted in the project's own
  HTTP application, servers that require OAuth, and resources or prompts as sources.

**Socket.IO events.** A Flask-SocketIO or python-socketio handler (`@socketio.on("run")`, `@sio.on("run",
namespace="/jobs")`, `@sio.event`, on a server bound to the name `socketio` or `sio`) receives what any client sends
with the event. Its data arguments are sources of kind `socket-event`, with the encoding `socketio`; python-socketio's
session id and the `connect` and `disconnect` events are left out. The Flask adapter gives each handler a route, and
the oracle container sends the event with an Engine.IO v4 long-polling client: it opens a session, connects the
namespace, emits the event with an acknowledgement id, reads the answer and disconnects. Command and code injection,
path traversal, SSRF and XXE are attacked this way; a finding of another family behind an event is `skipped`, with
its reason. Not covered yet: Socket.IO servers outside a Flask application (their findings are reported, not
attacked) and servers that do not speak Engine.IO version 4 (Socket.IO 3 and later do).

`pyspector routes` lists the tools and the events ([explore a project](#explore-a-project-routes-and-explain)).

### Odoo: a search domain evaluated as superuser

Odoo's web client calls model methods over JSON-RPC (`/web/dataset/call_kw/<model>/<method>`), and every signed-in
internal user chooses the domain of a search. A model's `_search` override receives that domain, also when the user
searches another model whose domain follows a relational field to this one. PySpector proves one class there:
`ORM_SUDO001` (family `orm-injection`, verifier `orm`, High, CWE-863), a caller's domain evaluated as superuser.

- *What is found.* An Odoo model is a class whose base is the ORM's `Model` or `AbstractModel` as its module imports
  it (`models.Model` after `from odoo import models`). The `domain` parameter of its `_search` override is a source of
  kind `odoo-rpc`. When the override hands the conditions of the domain to a callback it defines
  (`domain.map_conditions(adapt_condition)`), the callback's first parameter carries them. The sink is an ORM search
  (`_search`, `search`, `search_count`) called on a receiver that calls `.sudo()`
  (`self.env['x.terms'].sudo()._search(Domain('id', 'any!', cond.value))`): the sub-domain is evaluated without the
  caller's access rights, so a condition on a field restricted to a group the caller lacks is evaluated anyway. The
  domain is a source for this rule only: no other rule takes it, it crosses no call but the one to the callback, and a
  request value in a domain the code writes itself is no domain the caller chose. The descriptor and the JSON report
  name the model (its `_name`, else its `_inherit`) and the many2one field the callback compares in `entry.odoo`.
- *How it runs.* The scanned tree must be an Odoo source tree (`odoo/release.py` and `odoo-bin` at its root). It runs
  on Odoo's official image of the series that `odoo/release.py` declares (`odoo:20.0`), which ships the series'
  dependencies: nothing is inferred or installed. The tree's own `odoo-bin` runs with its addons paths, and the
  image's own Odoo is hidden (an empty read-only directory over it), so the server runs the tree's code: otherwise
  Odoo would load every addon the image bundles from the image. The sandbox copies the core, the addons that the
  install needs (the addon that holds the finding, its dependencies and the addons that Odoo installs with them) and
  the Python files of all the other addons: a new database lists every addon, and addons import each other's modules.
  PostgreSQL is a sandbox service that the image reaches as it expects (host `db`, role `odoo`). The container creates
  a new database with that addon installed (`-i <addon> --stop-after-init`), then serves it. Each addon of the tree is
  an entry of its own. The tree must hold what the install loads: a checkout without `static/src` cannot install an
  addon whose data loads an image from there, and the sandbox reports the install's error.
- *How it is proven.* Once the server runs, the database's administrator (the `admin` account that the base module
  creates) reads the running registry. It finds the comodel of the field the callback compares and the comodel's
  stored numeric fields restricted to groups. It creates an internal user with nothing but the base user group, and a
  record of the vulnerable model that another model (the *hop*) reaches through an x2many field that this user may
  search, on a record whose id is also a comodel record's (the override compares the two). Each plan stores a fresh
  canary number in a protected field of that comodel record, as the administrator. Then the user counts the hop's
  records whose x2many holds a record whose many2one matches `<protected field> > canary - 1`
  (`[(hop, 'any', [(m2o, 'any', [(field, '>', canary - 1)])])]`; through the hop, Odoo's optimizer turns the inner
  `any` into the superuser `any!`). The oracle (`protected-field-differential`) needs a positive count, with the
  superuser search in the callback carrying this run's threshold. The negative control is the same count above the
  canary: zero. The other control is the user's own search of the protected field: refused with `AccessError`.
  `exploitation.odoo` records the model, the fields and the hop, and the reproduction is the JSON-RPC calls as `curl`
  with each session's cookie jar.
- *How it is rated.* A signed-in user reads what the user's access rights hide: `PR:L`, `VC:H`, no integrity impact.
- *Not covered yet.* Other overrides that evaluate a caller's domain as superuser, a protected field that is not a
  stored number, and a database where no record of the vulnerable model shares its id with a comodel record. The
  administrator's password must still be the one that the base module sets.

### Odoo: controller routes of a repository of addons

A repository of addons (directories at its root that each hold an addon, with `__manifest__.py` and `__init__.py`)
has the routes of its controllers attacked as Odoo serves them.

- *What is found.* A method of a controller class decorated with Odoo's route decorator (`@http.route(...)`, as the
  module imports it) is an entry. Its parameters are the request's: a URL variable of the path, else a query or form
  parameter of an `http` route (query when the route takes GET, the default; form otherwise), or a parameter of a
  `jsonrpc` call. The keys a handler reads off its `**kw` are inputs too. Paths and types that the decorator names
  through constants are evaluated, also when another addon of the repository exports them.
- *Flows that start outside a handler.* A flow that starts in a function no route decorator is on is attacked through
  the route of the nearest handler whose calls reach that function. That function may be a helper of the controller
  that reads the request Odoo binds for every request, or a model method that a handler calls. The calls followed are
  those whose callee the code names:
  - `self.method()` and `super().method()`: the class, the classes of the repository it derives from, or every class
    of the same model;
  - a function of the module, or one it imports from the repository;
  - `<...>.env['model'].method()`, also through `sudo()`, `with_user()`, `with_context()`, `browse()` and `exists()`,
    and through a local name bound to the model.

  A method called on a record that a lookup returned names no callee, so a flow that only such a call reaches has no
  route.
- *How it runs.* On Odoo's official image of the series that the addon's manifest declares in its `version`
  (`19.0.1.2.2` is series 19.0). Each addon runs on its own series, with the repository as an addons path beside the
  image's addons. The database gets the addon that holds the handler, the addons it depends on and the addons that Odoo
  installs with them. The Python packages that the manifests declare (`external_dependencies`) are installed for the
  image's interpreter when the image's Odoo does not already find them (Odoo's own check), so a package the image
  ships is never replaced. The sandbox copies the install's addons and only the Python files of the other addons.
- *An addon from another repository.* When an addon depends on one that neither the repository nor the image holds,
  Odoo refuses the install. In the AI lane, the model is asked where that addon lives for the series, given the
  repository and the manifest of the addon that needs it. Each source it names is cloned from public GitHub without
  credentials, and used only when the addon's manifest is there, is installable and declares the same series. The
  addon is placed beside the repository's, with the Python packages it declares, and the start that follows proves the
  source. The run's events and a verified finding's reproduction environment (`fetched`) name the source that was
  used.
- *When the install fails.* The finding's reason starts with what stopped Odoo, in a sentence: the dependency that no
  addons path holds, the declared Python package that did not install, or the addon's own data file and line that do
  not load on its series (the addon does not install as published), followed by Odoo's log.
- *How it is attacked.* An `http` route gets the payload in its query or form, and a `jsonrpc` route in the call's
  `params`. A route that needs a signed-in user (`auth='user'` or `'bearer'`) is called by an internal user with
  nothing but the base user group, whom the administrator creates. A `bearer` route also gets the headers of a
  browser's own navigation (`Sec-Fetch-*`), with which it accepts that user's session instead of an API key.
- *Not covered yet.*
  - An addon that depends on an addon of another repository, outside the AI lane or when the model names no source
    that holds it (Odoo refuses to install it).
  - POST `http` routes that keep Odoo's CSRF check (no CSRF token is sent yet).
  - Routes registered at runtime from records, whose paths are data rather than code.
  - A handler whose `@http.route()` declares no path because it overrides a route of the image's addons.

### CORS, uploads and mass assignment

Three classes that JSSpector already proves are now detected, verified and fixed here too:

- **CORS grants with credentials** (`CORS001`, family `cross-origin-access`, verifier `cors`, High, CWE-942).
  PySpector reports the request's `Origin` written into the `Access-Control-Allow-Origin` response header, as in
  `response.headers["Access-Control-Allow-Origin"] = origin`. The same assignment inside `if origin in ALLOWED:` is an
  allowlist and is not reported. The proof (oracle `credentialed-cors`) sends a request from a per-run foreign origin
  (then a name that only starts like `localhost`, and the HTTPS spelling). The answer must grant that very origin
  together with `Access-Control-Allow-Credentials: true`, which lets a page on any site read the user's responses with
  their cookies; the same request without an `Origin` must get no such grant. CORS configured by a middleware when the
  application starts is not covered.
- **Uploads served back as pages** (`UPLOAD001`, family `unrestricted-upload`, verifier `upload`, High, CWE-434).
  PySpector reports an upload saved under the file name its sender chose, as in
  `f.save(os.path.join(UPLOADS, f.filename))`: the file keeps the extension, and so the type, that its sender gave
  it. The proof (oracle `served-upload`) uploads a per-run `.html` page, then an `.svg`, whose script calls the
  oracle. The upload must come back from the application's own origin as a page, not as a download, and its script
  must run in the sandbox's headless browser; the same page uploaded as `.txt` must run nothing. Without a browser the
  result is `inconclusive`, never `verified`.
- **Mass assignment** (`MASS_ASSIGN001`, family `mass-assignment`, verifier `mass_assignment`, High, CWE-915).
  PySpector reports the whole request body unpacked into a model the project declares: `User(**request.get_json())`,
  `Note.objects.create(**request.POST.dict())`. A model is a class whose bases reach Flask-SQLAlchemy's `db.Model`,
  Django's `models.Model` or a SQLAlchemy declarative base. Named fields (`User(name=data["name"])`) and validated
  copies (`User(**schema.load(data))`) are not reported. The proof sends the route's own write plus one field that the
  model declares and the route does not expect (a role, a flag, a balance; never a name the model lacks), then reads
  the record back through the application's own GET routes. A text field must come back holding this run's token
  (oracle `stored-value`); a flag or a number must hold the value sent, while the same write without that field
  stores another one (`state-differential`). The fix operator `mass-assignment-allowlist` keeps only the fields the
  route names and those the model requires; when the route names none of them, it refuses rather than guess. Not
  covered yet: writes that update an existing record, and SQLModel models.

CORS grants and served uploads have no deterministic fix operator: their fixes come from the AI fix lane
(`--ai-fix`). The older rules `CORS780` (a literal `Access-Control-Allow-Origin: *` grant, which a browser never lets
a page read with credentials) and `UPLOAD753` (a regular expression for Django's `request.FILES[...].save(`) stay
static-only.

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
another application object of the same directory serves is marked as such. The tools of an MCP server are listed too,
with the method `TOOL`, the tool's name in place of a path (`*` for the low-level server's `call_tool` handler, which
serves every tool) and the tool's arguments as inputs. So are the Socket.IO events of a Flask application, with the
method `SOCKETIO`, the server's path and the event. Neither is an HTTP operation of the application, so the OpenAPI
document leaves them out.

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

**What it needs.** Docker; a GitHub token in `GITHUB_TOKEN` or `GH_TOKEN` for GitHub discovery and contact checks
(the Odoo Apps artifact source does not need one); the `claude`
command for the AI lanes and the peer review; and the `satori-v2` command with a Satori profile for `--satori-sync`.
`--preflight` checks all of them, and every pass runs the same checks first (`--skip-preflight` skips them).

**Which repositories.**

- *Discovery*: repositories pushed in the window `--since` (default `24h`; also a date) to `--until`, with
  `--min-stars`, `--limit`, `--language` (default `Python`) and `--max-size-kb` (default 100 MiB, checked again after
  cloning). The window is split by push date to get past GitHub's limit of 1,000 results per search, and the parts
  already covered are remembered. `--repos FILE` replaces discovery with a list of repositories or local paths.
- *Odoo Apps without a public repository*: `--odoo-apps FILE` takes one canonical 19.0 or 20.0 Apps module listing
  URL per line. A ZIP is accepted directly only when the store exposes a same-site download link. When its download
  needs a browser or account, obtain the ZIP through the store and place it at
  `DIR/<series>/<technical_name>.zip`, then pass `--odoo-archive-dir DIR`. PySpector never bypasses that download
  flow. It validates and pins the ZIP by SHA-256 before queueing, retains it for retries, and records an acquisition
  block explicitly. The target addon or its listing must publish a contact channel to pass the usual contact gate.
- *Only if the developers can be told*: GitHub's private vulnerability reporting, a security policy GitHub shows for
  the repository (`SECURITY.md`: Satori links it on the issue, so a person reads how the developers take reports when
  no email is found), an email address in a security policy (`SECURITY.md`, `security.txt`), in packaging metadata,
  contact files or the README/CONTRIBUTING, the owner's public email or profile README, or a LinkedIn profile the owner
  lists on GitHub. `--analyze-uncontactable` analyzes the others too.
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

**Docker verifications.** How many repositories build and verify in Docker at once is a separate limit, the
verification slots, whose ceiling is half the machine's CPUs (at least 2). On Linux a second governor moves them under
that ceiling with JSSpector's rules, from the kernel's pressure stall information (PSI) and the machine's use. With the
default `--utilization` of 0.8, it sheds a quarter of the slots when memory use reaches 87%, or when tasks stall on
memory while it is at least 70% used; one slot when CPU use averages 88% or more over two minutes; and one when all
tasks stall on I/O at least 25% of the time over two minutes while every slot is busy (never below a quarter of the
ceiling). It adds a slot back only when CPU and memory use are at 70% or less, I/O stalls are under 25%, downloads stay
under 90% of `--network-ceiling-mbps` (the rate in MB/s at which your link levels off, when you give it), every slot
is busy with work waiting, and 150 seconds have passed since the last change. Without pressure stall information
(macOS, a kernel without PSI) the slots stay at the ceiling. The dashboard's `[` and `]` keys, or `verify_slots` in the
state directory's `control.json`, hold the slots by hand; only the memory guard may still lower them.

**Free disk.** While the state directory's volume, or Docker's data root when Docker runs on the same host, has less
than `--min-free-gb` GiB free (default 10; 0 turns it off), no new clone, image build or verification starts. The
work waits, the wait does not count against the repository's time, no repository is lost, and everything resumes once
disk is freed. The BuildKit cache is measured and reported, never pruned: its records carry no labels, so a prune
could not be limited to PySpector's own on a Docker daemon that other tools share. The events
`online.verification_slots`, `online.disk_floor` and `online.docker_cache` record each decision, each crossing of the
floor and each measurement, and the summary's `resources` section sums them up.

**Budgets.** Per repository: `--verify-timeout` (900 s for the whole verification; in `scan` the same option is
per finding), `--verify-extended-timeout` (1800 s, at least `--verify-timeout`), `--fix-timeout` (1200 s),
`--build-timeout` (600 s), `--clone-timeout` (120 s) and `--repo-attempts`; per finding: `--max-attempts` and
`--verify-candidate-hard-timeout` (180 s, as in [`scan`](#time-budgets)). The first time an attempt of one of a
repository's findings reaches the planned sink, the repository's verification gets the extended budget instead, once,
and the job's own deadline grows by the difference (900 s by default); a route that merely answers extends nothing.
The events `verify.budget.extended`, `verify.budget.cut` and `pipeline.verify.budget_extended` record these
decisions, and each repository's `result.json` and `repo.end` event count them in `budget_decisions`. With
`--run-minutes`, no new repository starts during the last `--run-drain-minutes` (15), so the work in flight can
finish its verification, fix, review and filing.

**Watching and stopping.** The dashboard shows the progress of each pool, verified and fixed issues per hour, the
peer-review decisions and the Satori filings, why findings ended `inconclusive`, a "time budgets" line (the findings a
sink signal gave more time, the findings stopped before all their plans ran), the bottleneck, the machine (CPU,
memory, I/O stalls, downloads, free disk and its floor, the BuildKit cache), the verification slots and the signal
that holds them, the active jobs, and the recipes: the corpus by kind and maturity, what changed since the pass
started, how many findings used a recipe and how many proofs and fixes a recipe enabled. Keys: `q` stops safely,
`+`/`-` change the number of jobs by hand, `[`/`]` change the verification slots by hand, and `a` gives both back to
the governors; with `--watch`, `q` only closes the view and `s` stops the pass. `--no-tui` prints plain logs instead.
A pass also stops on SIGINT/SIGTERM or when a `stop.flag` file appears in the state directory; interrupted work goes
back to the queue and the next pass resumes it.

**The state directory** (`--state-dir`, default `runs/pyspector-online`) holds the queue, the events, the summary and,
per repository, the v2 report with the exploit evidence, the contact channels and the review. It also keeps what must
survive a stop: the Satori filings and peer reviews still to deliver (`satori-sync.json`, `peer-review-retries.json`
and the directories of the same names that hold their payloads) and the private replay store of proven model-written
fixes (`evolve/fix-examples/`). It names the analyzed repositories, so it stays private. Two passes cannot share it:
the second one exits with code 3.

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
  reported without a fix rather than held forever. A fix must also cover the sink's call made on the same arguments
  elsewhere in the file (a second identical `re.sub` over the same message): the fix lane names those lines and,
  in a file too large to send whole, includes them in the excerpt it sends. A false positive or a rejected fix quarantines the recipes that
  produced it. Earlier verdicts on the same finding are kept in `~/.cache/pyspector/peer-precedents.json` and shown
  to the reviewer. A review whose model call failed for a reason that says nothing about the finding (a timeout, a
  usage limit, an API 5xx error, a CLI process that ended without answering) is deferred, not lost: its evidence waits
  in `peer-review-retries/` in the state directory, and it is asked again later in the pass and at the start of the
  next one, up to three counted attempts (a usage limit waits for its reset without spending one). An invalid verdict
  is not asked again.
- **Filing in Satori** (`--satori-sync`). Only findings approved for publication are filed, as private Satori
  executions: one per repository, revision and evidence, so a finding is never filed twice. A finding is confirmed as
  a true positive only once Satori has marked its issue EXPLOITABLE, and the repository's contact channels travel with
  it so that a person can tell the developers. Each finding carries PySpector's own CVSS 4.0 vector, derived from what
  the proof showed: a network attack through the application's route (a local one for an MCP tool reached only over
  stdio), privileges only when the sandbox user was needed, user interaction for the classes that act in a victim's
  browser, and the class's impact narrowed to what was proven.
- **Filings survive interruptions.** Before the first call to Satori, a filing is recorded as pending with everything
  needed to redo it (a payload in `satori-sync/` in the state directory). A pending filing is resumed at the start of
  the next pass, every 60 seconds during a pass once its backoff has passed (5 minutes, doubling up to an hour), and
  once more when the workers are done; after 5 counted failures it moves to a `failed` section, payload kept. A stop,
  a refused account or a usage limit spends no attempt. When Satori refuses the account (HTTP 401, 402 or 403), no
  further filing reaches Satori in that pass: the approved findings stay pending for the next one, the pass keeps
  running, and the reason shows in the `satori.account_refused` event, in the summary's
  `delivery.satori.account_refused` and on the dashboard. The summary's `delivery` section (also in the `run.end`
  event) counts the filings synced, resumed, failed, skipped, given up and pending, and the review retries by outcome;
  the events `online.deliveries` (what was pending when the pass started), `satori.sync` (a filing done outside a
  repository's job) and `peer_review.retry` (a review asked again) follow them.
- PySpector contacts no one and opens no issues or pull requests in the analyzed repositories.

### How PySpector improves itself

Every proof teaches PySpector something it can reuse. What it learns is kept as *recipes*, in three corpora:

- **Exploit recipes** choose how to attack a kind of finding: which allowlisted request operators and which oracle.
  The routes and values always come from the project being verified.
- **Fix recipes** choose one of the 17 fix operators, with typed parameters, for a kind of finding. A fix recipe
  learned from a fix that a model wrote may instead only name the kind of change it made: that one is a hint, never
  executed ([below](#learning-from-fixes-a-model-wrote)).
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
recipes without learning, and `--publish` (opt-in) commits and pushes the validated recipe files, once [`pyspector
evolve gate`](#learning-from-real-findings-pyspector-evolve) has promoted that exact corpus. The recipes learned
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
again, and only after the A/B gate on real findings promoted that exact corpus. A recipe change committed by hand does
not go through the gate.

**Measured, not assumed.** A benchmark of small fixture applications, vulnerable and safe, split into train and
holdout, runs the same scan, verify and fix pipeline under five configurations with the same attempt budget: A, no
recipes; B, exploit recipes only; C, fix recipes only; D, exploit and fix recipes; E, every kind, detection included.
Every release must pass its holdout gate, which fails on a drop in static recall, a false-positive publication, a
regression or no gain from the recipes.

#### Learning from fixes a model wrote

A fix that the AI fix lane wrote and proved (with the peer review on, only one the reviewer approved for its exact
diff) is no longer lost:

- *Replay.* The finding's id, its file, the SHA-256 of the file's bytes and the exact diff go to a private store:
  `evolve/fix-examples/` in the online state directory, or `backfill/fix-examples/` in the benchmark directory for
  `evolve backfill` (directories 0700, files 0600), never the corpus or the package. When the same finding is met
  again on the same bytes, that diff is tried first, as strategy `replay`, and must pass the whole proof again; this
  works even with the AI lanes off. A replay that fails is shown to the model as a rejected candidate, and a replayed
  fix that the reviewer does not approve is forgotten. `--no-evolve` reads the store and saves nothing to it.
- *Credit.* When the proven change is what an allowlisted operator writes on the same file (comments and formatting
  aside), `fix.ai.recognized` names that operator, and the operator's fix recipe gets the credit.
- *Guidance.* Otherwise the change becomes an anonymous fix recipe that names one of seven kinds of change seen in
  proven model fixes: an argument list without a shell, the value quoted for the shell, a positional shell argument,
  the resolved path confined to its base, bound query parameters, a destination allowlist, and a resolved address
  check (the last two with redirects not followed). It holds no code and no parameters, and it stays guidance (or
  quarantined): nothing can execute it. A change that no rule recognises teaches nothing.
- *Examples.* The AI fix lane's prompt shows, as untrusted data, up to four matching guidance fix recipes and up to
  three changes proven earlier in the run for the same family (eight examples at most).

The anonymiser's leak check and the recipe review's private-term check ignore a private term that appears only inside
a vocabulary word, such as a word of the code inside `resolved-path-confined-to-base`.

### Learning from real findings: `pyspector evolve`

The fixture benchmark is small and synthetic; `pyspector evolve` also measures the scanner on real vulnerabilities
and helps it close its blind spots. Its benchmark is built from Satori: the PySpector findings of the advisories Satori
published and the ones it holds as verified true positives, each pinned to the revision it was verified at and split
into train and holdout by repository. Completed Odoo Apps online runs can add cases pinned to their downloaded ZIP
bytes. Those cases split by publisher and technical module identity, so one publisher's modules and versions of a
module stay on the same side. The benchmark names real sources, so it is written privately (files readable only by
you) under the git-ignored `corpus/regressions/satori/`. Building the Satori portion needs `satori-v2`.

```bash
pyspector evolve manifest                          # build the benchmark from Satori
pyspector evolve manifest --advisories-only        # only the findings of published advisories
pyspector evolve import-odoo --state-dir RUN_STATE   # add reviewed and refuted Odoo Apps cases with pinned ZIPs
pyspector evolve audit --config A --config D       # scan, verify and fix every case without and with recipes
pyspector evolve gate --corpus src/pyspector/corpus   # the A/B gate a recipe corpus must pass to be published
pyspector evolve backfill                          # findings without a proven fix: replay, prove, peer-review
pyspector evolve backfill --sync-fixes             # ... and attach each approved fix to its finding in Satori
pyspector evolve repair --case case-0123456789ab   # let an agent repair a case the scanner misses
```

- **`audit`** replays each case at its pinned revision under the [configurations](#how-pyspector-improves-itself) you
  name. It asks no model and can be resumed. A configuration that loses a case the baseline (A) detects, verifies or
  fixes is not accepted.
- **`import-odoo`** accepts only a finished run. Peer-approved verified findings become positives. Findings whose
  complete real attempts reached the planned sink carrying the payload but did not reproduce an effect become
  finding-specific negatives; inconclusive, budget-cut and no-sink attempts are excluded. ZIPs, listing URLs and
  publisher identifiers remain private. Reimporting the same run is idempotent; rebuilding the Satori manifest
  preserves imported cases.
- **`gate`** decides whether a recipe corpus may be published, with JSSpector's acceptance and decision rules. Every
  positive case of the benchmark, and as negative cases every finding the peer review rejected as a false positive
  or a marketplace run refuted with a real attempt,
  runs without recipes (A) and with the corpus's stable exploit and fix recipes (D), with the same attempt
  budget and no model. When stable detection recipes are present, it also runs E with all three recipe kinds and
  accepts detection lift only if A, D and E preserve positive cases and do not verify negatives. The corpus is
  promoted only if no configuration publishes a false positive, attaches a fix
  claimed proven without its whole proof or breaks a benign control, if D loses no case that A detects, verifies or
  fixes, and if the active comparison improves detection, exploit verification or proven fixes. Detection lift is
  eligible only in E. The outcome is `promote` (exit code 0), `held`
  (safe, but no gain: exit code 2) or `failed` (exit code 1), recorded privately as `<benchmark>/gate/<corpus
  sha256>.json`. `--dir` names the benchmark directory, `--corpus` the corpus to gate (default: the packaged one),
  and `--limit N` keeps at most N positive and N negative cases. Results are reused when the gate runs again on the
  same corpus, scanner and budget. The gate needs the benchmark, its checkouts and Docker, so it runs where the
  benchmark lives, never in the release workflow. `pyspector recipes publish` (which gains `--bench-dir`) and
  `pyspector online --publish` refuse to push recipes without a promoting record for that exact corpus over the
  current benchmark, naming why: `gate-missing`, `gate-invalid`, `gate-stale` or `gate-not-passed`. There is no
  override. An online pass changes the corpus it would publish, so its publish is refused until the gate ran on that
  corpus; the attestation it built is kept in `<state-dir>/publish/attestation.json`, and the summary says how to
  publish it with `recipes publish` once the gate promotes the corpus.
- **`backfill`** replays the findings that were filed without a proven fix, with AI fix candidates allowed (each one
  still proven), and has a proven fix peer-reviewed. Only with `--sync-fixes` is an approved fix attached to the
  existing finding in Satori, after Satori checks the verified exploit, the proven diff and a verdict approving that
  exact diff. A case already updated is not replayed. An approved fix that a model wrote is kept in the backfill's
  [private replay store](#learning-from-fixes-a-model-wrote) and tried first the next time.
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

- Rules for NoSQL injection (`NOSQL001`), ReDoS (`REDOS001`), XXE (`XXE002`), Zip Slip (`ZIPSLIP002`), CORS grants
  with credentials (`CORS001`), uploads served back as pages (`UPLOAD001`) and mass assignment (`MASS_ASSIGN001`),
  and new taint sinks ([the last three](#cors-uploads-and-mass-assignment)).
- New sources: the arguments of MCP tools (kind `mcp`) and the data of Socket.IO events (kind `socket-event`)
  ([beyond HTTP routes](#beyond-http-routes-mcp-tools-and-socketio-events)), and the domain of an Odoo model's
  `_search` override (kind `odoo-rpc`), with the rule `ORM_SUDO001` for a search of it as superuser
  ([Odoo](#odoo-a-search-domain-evaluated-as-superuser)).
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

With `-f sarif`, each result carries its verification and fix in `properties.pyspector`.

**Failing the job: `--fail-on`.** With `--fail-on SEVERITY` (`LOW`, `MEDIUM`, `HIGH` or `CRITICAL`), as in JSSpector,
the exit code also depends on the findings. The report is still produced:

| exit code | without `--fail-on` | with `--fail-on SEVERITY` |
|---|---|---|
| `0` | every other case: findings, unreadable files and scan errors do not change the exit code | the analysis is complete and no reported finding is at or above SEVERITY |
| `1` | the repository of `--url` could not be cloned | a reported finding (after `--severity` and the baseline) is at or above SEVERITY |
| `2` | wrong usage: an unknown option or value, or an option without the one it needs | the same |
| `3` | the verification infrastructure failed (for example, Docker is unavailable) | the analysis is incomplete: a file could not be read or parsed, or the `--url` clone, the scan engine, the report write or the verification infrastructure failed; 3 wins over 1 |

Code 3 is never a security result. With `--fail-on`, `--allow-incomplete` accepts files that could not be read or
parsed instead of exiting with 3. `--fail-on` counts every reported finding, verified or not: like JSSpector,
PySpector has no mode that fails only on verified findings.

**Pre-commit.** This branch's `.pre-commit-hooks.yaml` has two hooks. Both run `pyspector scan .` at the root of your
repository on every commit, so they scan the whole project, not only the files of the commit:

| hook | runs | blocks the commit |
|---|---|---|
| `pyspector` | `pyspector scan .` | never: it only reports |
| `pyspector-fail-on-high` | `pyspector scan . --fail-on HIGH` | on a HIGH or CRITICAL finding, or when the analysis is incomplete |

```yaml
repos:
  - repo: https://github.com/satoridev01/PySpector
    rev: SATORI_REVISION        # a commit or release tag of the satori branch
    hooks:
      - id: pyspector-fail-on-high
```

The `pyspector` hook with `args: [--fail-on, HIGH]` does the same. `git commit --no-verify` skips the hooks for one
commit.

### Releases

A release is tagged with PySpector's own release tag for the version in the code plus `-satori` (for example
`v0.2.2-beta-satori`), then `-satori.2`, `-satori.3`… for later releases on the same version, and only from a commit
of the `satori` branch. The tag runs the release gates (unit, integration, corpus, holdout and smoke tests), builds
the standalone Linux binaries, x86-64 and ARM64, each on its own architecture, and publishes them as a GitHub Release
with SHA-256 checksums, a CycloneDX SBOM per architecture, one `manifest.json` for both, and a build provenance you can
check with `gh attestation verify`. The release fails if either architecture fails. Before publishing, each archive is
smoke-tested on its own architecture in the image the Satori playbook runs it in (`python:3.12-bookworm`): its
`--version` and a scan of a small project. No binary may require a newer glibc than that image's (2.36): every ELF
file in it is checked. A binary unpacks to `pyspector-<version>-<target>/pyspector`, where the target is
`x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`. It has `--version` and `--self-test`, and it still needs
Docker to verify. `satori-ci` builds, checks and smoke-tests both architectures on every push to `satori`.

### Safety model

- **What runs where.** Scanning, route discovery and repository discovery are static. Verification, fix proofs and
  the project's own tests run only in the sandbox: Docker, or an environment you declared disposable. The `local`
  runtime is not isolated from the host's files or network, and with `--runtime auto` PySpector falls back to it when
  Docker is unreachable and the environment counts as disposable (for example, inside a CI job container).
- **Trees PySpector does not own.** A `scan --url` clone (the wizard's too) and an online run's checkout are scanned
  as trees PySpector does not own: their `.pyspector_baseline.json` is not read, since it could hide their own
  findings, and the AST cache lives in a new private temporary directory (mode 0700) outside the tree, removed when the
  scan ends. The scan writes nothing into such a tree, so a cache or a symlink that the tree ships can neither feed
  the scan nor redirect its writes. A scan of your own directory keeps its baseline and its cache in it, as before.
- **Docker.** Containers and networks are named `pyspector-*` and removed after each run; project images are kept as a
  cache, and `pyspector online` removes the ones older than an hour. The BuildKit cache is only measured, never
  pruned: its records carry no labels, so a prune could not be limited to PySpector's own.
- **Network.** In Docker, the application runs on an internal network without internet access; requests to it come
  from an oracle container on the same network, never from the host. On that network the oracle also answers to
  `rebind.callback.satori.ci`, a name that only the network's own DNS resolves, for the SSRF fix proof; nothing leaves
  the internal network. Beyond that, a run talks to package registries and image registries (building the images), to
  GitHub (discovery, contact channels, clones) and, when enabled, to the model endpoint, to Satori (filing) and to
  Satori's callback service, which gives out-of-band proofs a public host name when the run files in Satori (or when
  `PYSPECTOR_VERIFY_CALLBACK_URL` names one).
- **Privacy.** Repository names, paths, routes, payloads, credentials, responses and canaries are private run evidence
  in the state directory. Recipes carry vocabulary tokens only, checked by a privacy lint and an anonymiser leak check.
- **Models propose, evidence decides.** Payloads, oracles, controls and verdicts are built by the engine, never by a
  model. What a model proposes is checked against what the static analysis found (routes, input placements,
  allowlisted operators) and must pass the same proof, and PySpector, not the model, writes the evidence. The fix
  examples a model is shown are marked in its prompt as untrusted data, and a replayed fix must pass the whole proof
  again. The peer reviewer can approve, hold or reject, never verify. `--local-only`, or the three `--no-ai-exploit`,
  `--no-ai-fix` and `--no-peer-review` flags, keep a run free of models.
- **What can change PySpector itself.** Recipes only choose and parameterize allowlisted operators; they cannot add
  code, and a fix recipe that only names a kind of change is never executed. `--publish` pushes only validated recipe
  files, and only after `pyspector evolve gate` promoted that exact corpus. `evolve repair` is the one path where a
  model edits code: only the scanner's rules, engine and tests, behind the gates described above, as a commit you can
  review, and pushed only with `--push`.

### Reference

**Prerequisites by feature.** Verification: Docker (or a disposable environment for `--runtime local`; XSS and
served-upload checks there need the `.[browser]` extra, Playwright). AI lanes, peer review and `evolve repair`: the
`claude` command. `pyspector online`: a GitHub token. Filing in Satori and `pyspector evolve manifest|backfill`: the
`satori-v2` command of `satori-ci` 2.0.6 or later (a backfill attaches a fix with `issue import-fix`) and a Satori profile (`--satori-profile` or `SATORI_PROFILE`). `pyspector evolve gate`: the
benchmark (`evolve manifest`), its checkouts and Docker.

**Environment variables.**

| variable | effect |
|---|---|
| `PYSPECTOR_DISPOSABLE=1` | declares the environment disposable, allowing `--runtime local` |
| `PYSPECTOR_VERIFY_PROGRESS=1` | streams verification events to stderr |
| `PYSPECTOR_VERIFY_BUILD_TIMEOUT`, `PYSPECTOR_VERIFY_START_TIMEOUT`, `PYSPECTOR_VERIFY_REQUEST_TIMEOUT` | image build (600 s), application start (90 s) and request (20 s) timeouts, which have no `scan` option |
| `PYSPECTOR_VERIFY_CANDIDATE_HARD_TIMEOUT` | the default of `--verify-candidate-hard-timeout` (180 s) |
| `PYSPECTOR_CORPUS_DIR` | the recipe corpus to use (and learn into) instead of the packaged one |
| `PYSPECTOR_XSS_BROWSER=off` | turns off the host's headless browser, which checks XSS and uploads served back as pages under `--runtime local` (those checks then end `inconclusive`); in Docker they use a browser container on the sandbox network |
| `PYSPECTOR_VERIFY_CALLBACK_URL` | a callback host registered beforehand, for out-of-band proofs outside online runs |
| `PYSPECTOR_ATTEST_KEY`, `PYSPECTOR_ATTEST_KEY_FILE` | HMAC key that signs recipe review attestations |
| `GITHUB_TOKEN`, `GH_TOKEN` | GitHub token of `pyspector online` |
| `SATORI_PROFILE` | Satori credential profile of `--satori-sync` |
| `LLM_API_KEY`, `LLM_BASE_URL` | an Anthropic-compatible endpoint for the model lanes instead of your Claude login |

**For developers.** `python -m pyspector.evolve.experiment` runs the fixture benchmark (configurations A to E,
`--gate` for the release gate), and `scripts/release/gates.py --strict` runs the release gates locally.
