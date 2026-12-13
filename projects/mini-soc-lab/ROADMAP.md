# Roadmap

This is a learning project. Roadmap items are proposals, not claims of completed functionality.

## Near term

- [ ] Record and publish exact VMware, operating system, Wazuh manager, and agent versions from a fresh reproduction.
- [ ] Validate the parser against a sanitized alert export captured from the maintainer's own lab.
- [ ] Add fixture cases for optional/missing Wazuh fields found in real versioned exports.
- [ ] Add a CSV summary output option if there is a clear user need.
- [ ] Document the Wazuh version(s) used for each verified lab exercise.

## Later

- [ ] Package the summarizer for straightforward installation, after deciding whether the CLI is stable enough for a first release.
- [ ] Add community-requested features with tests and documented examples.
- [ ] Publish a tagged release after reproducibility and privacy checks are complete.

## Non-goals

- Replacing Wazuh, its rules engine, or its dashboard.
- Claiming production-grade detection coverage.
- Collecting, uploading, or centrally storing users' raw security logs.
