<div id="header" align="center">
  <img src="https://media.giphy.com/media/YRMb6dd7zprS00JdGZ/giphy.gif" width="100"/>
</div>

# Contributing to PySpector

First off, thank you for considering contributing to PySpector! We're excited to have you. Every contribution, whether it's a new feature, a bug fix, or a new rule, helps us make Python code, safer for everyone.

This document provides a simple guide to get you started.

---

## 💡 How Can I Contribute?

There are many ways you can contribute to the project:

* **Reporting Bugs**: If you find something that isn't working as expected, please [open an issue](https://github.com/ParzivalHack/PySpector/issues).
* **Suggesting Enhancements**: Have an idea for a new feature or a way to improve an existing one? We'd love to hear it.
* **Writing New Rules**: The heart of PySpector is its ruleset. Adding new rules to detect vulnerabilities is one of the most valuable ways to contribute.
* **Improving the Code**: If you see an opportunity to improve the Python or Rust code, feel free to [submit a PR](https://github.com/ParzivalHack/PySpector/pulls).

---

## 🚀 Getting Started

To get the project running on your local machine, you'll need to set up a few things.

### Prerequisites

1.  **Python**: Python 3.9 or newer is required (Python 3.14 is recommended). You can check your Python version by running `python --version`.
2.  **Rust**: The core engine of PySpector is written in Rust. Install it via [rustup](https://rustup.rs/) and verify with `rustc --version` and `cargo --version`.

### Development Setup

1.  **Fork Pyspector and Clone your Repository**:
    ```bash
    git clone https://github.com/YOURUSERNAME/PySpector.git
    cd PySpector
    ```

2.  **Create a Python 3.14 Virtual Environment**:

    **On Linux/macOS (Bash)**:
    ```bash
    python3.14 -m venv venv
    source venv/bin/activate
    ```

    **On Windows (PowerShell)**:
    ```powershell
    python3.14 -m venv venv
    .\venv\Scripts\Activate.ps1
    ```

3.  **Install the Project in Editable Mode**: This is the most important step. This command will compile the Rust engine and install the Python package in a way that lets you make changes without reinstalling.
    ```bash
    pip install -e .
    ```

4.  **Verify the Installation**: You should now be able to run PySpector directly.
    ```bash
    pyspector --help
    ```

---

## 🧪 Testing and Development

Before submitting a PR, please ensure your code passes tests and adheres to code quality standards.

### Running Tests

Run the unit tests using Python's unittest framework:
```bash
python -m unittest discover tests/unit -v
```

Or run a specific test file:
```bash
python -m unittest tests.unit.test_ai_rules -v
```

### Code Quality

The project uses **Ruff** for linting and code formatting. Install it if not already included:
```bash
pip install ruff
```

**Check for linting issues**:
```bash
ruff check src/
```

**Auto-format your code**:
```bash
ruff format src/
```

**Fix common issues automatically**:
```bash
ruff check --fix src/
```

### Type Checking

The project uses **MyPy** for type checking. Ensure your code has proper type hints:
```bash
mypy src/
```

### Before Submitting a PR

Run this checklist to ensure your changes are ready:

1. **Install in editable mode**: `pip install -e .` (compiles Rust engine)
2. **Run all tests**: `python -m unittest discover tests/unit -v`
3. **Check linting**: `ruff check src/`
4. **Format code**: `ruff format src/`
5. **Run type checks**: `mypy src/`

Fix any issues found before pushing your changes.

---

## 📝 Adding a New Rule

Adding a new rule is a great way to make a big impact. Rules are defined in the `.toml` files located in `src/pyspector/rules/`.

* **Simple Regex Rules**: For rules that can be found with a simple text search, you can add a new `[[rule]]` to `built-in-rules.toml`. Just define a `pattern` using a regular expression.
* **AST-Based Rules**: For more complex rules that need to understand the code's structure, you can define an `ast_match` pattern. This allows you to target specific Python AST nodes, like function calls with certain arguments.
* **Taint Analysis Rules**: To track the flow of untrusted data, you can define new `[[taint_source]]` or `[[taint_sink]]` rules.

When adding a new rule, please include a clear `description`, a `severity` level, and helpful `remediation` advice.

---

## Writing Custom Rules

PySpector rules define *what* the engine looks for during analysis. Each rule describes a pattern or behavior that represents a potential security issue.

A rule typically consists of:
- Metadata (name, severity, description)
- A matcher or condition
- A message explaining the issue

Rules are loaded at runtime and applied uniformly across the scanned codebase.

### Minimal Example

Below is a minimal conceptual example of a rule:

```toml
file_pattern = "*.py"

[[rule]]
id = "PY200"
description = "Use of 'eval' detected."
severity = "High"
remediation = "Avoid using eval(). Use safer alternatives like ast.literal_eval or explicit parsing."
ast_match = "Call(func.id=eval)"
```


## ✅ Submitting Your Contribution

Ready to submit your changes? Just follow these steps:

1.  **Create a new branch** for your feature or bug fix.
    ```bash
    git checkout -b my-new-rule
    ```
2.  **Make your changes** and commit them with a clear message.
    ```bash
    git commit -m "feat: Add new rule to detect insecure cookie settings"
    ```
3.  **Push your branch** to your fork.
    ```bash
    git push origin my-new-rule
    ```
4.  [**Open a Pull Request**](https://github.com/ParzivalHack/PySpector/pulls) on the main PySpector repository. Please provide a clear description of what you've done.

We'll review your contribution as soon as we can. Thank you again for considering helping to improve PySpector!


---

## 🧪 Testing the `satori` additions

This section only applies to the long-lived `satori` branch (PySpector Online: runtime verification, fixes and
recipe evolution). The upstream instructions above are unchanged and the upstream unit tests still
run the same way. `pytest` is the runner for the new suites (`pip install pytest jsonschema libcst flask fastapi
starlette uvicorn django djangorestframework aiohttp httpx beautifulsoup4 pyyaml` next to the project's own
requirements; `pip install -e . --no-build-isolation` rebuilds the Rust core after changing `src/pyspector/_rust_core`).

| suite | command | what it needs | typical time |
|---|---|---|---|
| unit (offline, includes the upstream tests) | `python -m pytest tests/unit -q -p no:cacheprovider` | nothing external | 2-3 min |
| integration (real sandbox, real CLI, real fixes) | `PYSPECTOR_DISPOSABLE=1 python -m pytest tests/integration -q -p no:cacheprovider` | local runtime (loopback only); Docker tests skip without a daemon | several min |
| acceptance (one executed check per `PLAN.txt` criterion) | `python -m pytest tests/acceptance -q -p no:cacheprovider` | git, bash, curl; sets `PYSPECTOR_DISPOSABLE=1` itself | several min |

* **Disposable environment.** Tests that run fixture applications use the *local* sandbox, which refuses to run unless
  `PYSPECTOR_DISPOSABLE=1` (or `/.dockerenv`). Set it only in a throw-away container, VM or CI job; the integration
  tests set it through a fixture. Fixture apps live in `tests/fixtures/apps/<framework>/<name>/`; the scanner
  excludes `*/tests/fixtures/*` and `test_*` paths, so tests that *scan* a fixture copy it to a temporary directory
  first (and fixture files must not start with `test_`).
* **Docker.** The Docker-runtime tests (`tests/integration/test_docker_sandbox.py`, `test_e2e_flask_command_docker.py`)
  need a reachable daemon and permission to build one small image from the Python base image (network access for the
  dependency install only). They create only resources named `pyspector-*` and remove them; never run
  `docker system prune` on a shared machine. Without Docker they are skipped, which is reported.
* **XSS needs a browser.** `tests/integration/test_xss_playwright.py` runs only when Playwright and a Chromium build are
  installed; without them XSS findings are `inconclusive` by design.
* **Marker `acceptance_slow`.** The heavy acceptance checks (real scans of all four frameworks, the holdout experiment,
  the upstream suite in a subprocess) carry it and run by default; use `-m "not acceptance_slow"` for a quick pass.
* **No network, no pushes.** Tests must stay offline (servers bind ephemeral loopback ports, GitHub is never contacted)
  and must never push. Publishing tests use local bare repositories only. Never commit secrets or tokens.
* **Python 3.9.** Source under `src/` must stay Python 3.9 compatible (`from __future__ import annotations`, no `match`,
  no `X | Y` at runtime) and importable on Windows; the probe runtime shipped into sandboxes is stdlib-only.
* **Corpus.** Recipes under `src/pyspector/corpus/` are data, not code, and are normally changed only by the guarded
  promotion workflow (`pyspector recipes stage|review|promote|publish`); scanner code and compiled operators change through reviewed PRs.
