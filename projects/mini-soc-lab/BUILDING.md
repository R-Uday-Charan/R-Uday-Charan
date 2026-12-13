# Building and release process

The Python utility is packaged with PEP 621 metadata in `pyproject.toml`. It has no runtime dependencies and supports Python 3.10 or later.

## Build locally

From this directory:

```bash
python -m pip install --upgrade build
python -m build
```

The resulting files are placed in `dist/`. Inspect the source distribution and wheel before distributing them.

## Publishing to PyPI

The package metadata currently uses the distribution name `wazuh-alert-summary`. Check that this name is available and register the project with PyPI before attempting publication; this repository has not published a release.

Prefer PyPI Trusted Publishing rather than storing a long-lived PyPI API token in GitHub:
1. Create or sign in to the maintainer's PyPI account.
2. Register the project name after confirming availability.
3. Configure a Trusted Publisher for this GitHub repository and the intended release workflow/environment.
4. Review the workflow permissions and release contents before publishing.
5. Publish a tagged release and verify the package page and install instructions.

The repository maintainer must complete the PyPI account and Trusted Publisher setup. This repository automation does not bypass PyPI ownership or verification. Never put PyPI credentials in a commit, issue, or chat message.
