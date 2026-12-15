# Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

## Scope
Only the Windows binaries (`overtop.exe`, `otop.exe`) built from this repository by the GitHub Actions workflow `.github/workflows/release.yml` are submitted for signing. Nothing built elsewhere is signed.

## Roles
- Authors / committers: members of https://github.com/huntandharden/OverTop with write access (currently: @huntandharden).
- Reviewers: @huntandharden (pull request review before merge).
- Approvers: @huntandharden (manual approval of every signing request).

All members with signing access use multi-factor authentication on GitHub and SignPath.

## Release controls
- Binaries are built from tagged source in GitHub Actions and submitted to SignPath from that run (origin verification).
- Every release signing request needs manual approval.
- SHA-256 checksums are published with each release.

## Privacy
OverTop runs locally, listens only on 127.0.0.1 and sends no telemetry. It contacts external services (e.g. VirusTotal, AI providers) only when the user configures and triggers it. See the privacy section of the README.

## System changes
The portable build changes nothing outside its folder. Optional service installation is explicit (`otop service install`) and removable (`otop service uninstall`).
