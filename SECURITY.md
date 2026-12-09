# Security policy

## Reporting a vulnerability in Redloom

Redloom is a security tool, so bugs in it can put targets or operators at risk. Examples: a scope bypass, an untrusted-content injection that makes an agent act on target instructions, a leak of secrets into logs or reports, or an unauthenticated local API.

**Please report privately.** Do not open a public issue.

1. Use GitHub's **"Report a vulnerability"** button on this repository's **Security** tab (private vulnerability reporting).
2. If that option is not available, open a public issue that says only "requesting a security contact", with no details, and the maintainer will reach out.

Please include the affected version or commit, the steps to reproduce (against a local lab target only), and the impact. Expect an acknowledgement within 7 days. This is a single-maintainer project, so timelines are best-effort. Please give a reasonable window to fix the issue before public disclosure.

In scope for reports: Redloom's own code, default configuration, Docker images built from this repo, and documentation that would lead users into unsafe setups.

Out of scope: vulnerabilities in targets you tested with Redloom (report those to the target owner), and issues in third-party dependencies that are already publicly known (an upgrade PR is still welcome).

## Supported versions

Pre-alpha: only the latest commit on `main` is supported.

## Responsible use

- Use Redloom **only** against systems you are explicitly authorized to test, within the written scope and time window of that authorization.
- Keep the scope file accurate. Redloom enforces what the file says, so it can only be as correct as the file.
- Prefer staging over production. On production, keep approval gates on and rate limits conservative.
- Use the `identification` settings so the client's defenders can recognise test traffic.
- Run data (`runs/`) contains target data and possibly credentials. Store it according to your engagement's data-handling rules and delete it when the engagement ends.
- Respect the licences of tools you connect. For example, Burp Suite's EULA restricts automated service offerings to third parties and use in CI pipelines.
- Redloom must not be used or modified for malware, evasion, persistence, credential theft from end users, or attacks on systems without authorization. Contributions in that direction will be rejected.
