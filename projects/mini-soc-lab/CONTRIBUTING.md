# Contributing to the Mini SOC Lab

Thanks for helping make this learning lab and its Python alert-analysis utility clearer, safer, and easier to reproduce.

## Current validation request

The project is looking for independent compatibility checks against sanitized exports from different Wazuh versions. See [issue #3](https://github.com/R-Uday-Charan/R-Uday-Charan/issues/3) for the exact request and privacy requirements.

## Good contributions

- Correcting inaccurate or outdated Wazuh configuration guidance
- Adding tested, version-pinned setup steps
- Improving lab diagrams or alert-triage explanations
- Adding unit tests for the alert-analysis utility
- Adding safe, non-destructive test cases
- Clarifying troubleshooting and isolation recommendations

## Before submitting

1. Reproduce the change in an isolated lab you control.
2. State the operating system and Wazuh version tested.
3. Include exact steps and expected versus observed results.
4. Remove secrets, tokens, public IPs, personal data, and identifying logs/screenshots.
5. Run the test suite with `python -m unittest discover -s tests -v`.
6. Keep demonstrations benign and non-destructive.

## Pull request checklist

- [ ] I describe the problem and the proposed improvement.
- [ ] I identify the versions and environment tested (or explicitly say not tested).
- [ ] I provide reproducible steps and expected results.
- [ ] I checked that evidence contains no sensitive information.
- [ ] I only tested systems I own or have explicit permission to assess.

This is an educational documentation project, not a production detection product. Please avoid claims about efficacy or coverage unless supported by documented testing.
