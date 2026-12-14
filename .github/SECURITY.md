# Security Policy

## Supported versions

| Version | Supported          |
|---------|--------------------|
| 2.6.x   | :white_check_mark: |
| < 2.6   | :x:                |

Security fixes land on the latest release only. Older versions are not
backported.

## Reporting a vulnerability

Please report security issues **privately**. Do not open a public issue,
and do not post details in public chat before a fix is available.

### Preferred: GitHub private vulnerability reporting

1. Open the **Security** tab of this repository.
2. Click **Report a vulnerability**.
3. Describe the issue. The report stays private to the maintainers.

### Alternative: email

`q114514z_2025@qq.com` — use the subject line `[SECURITY] tianguafangge`.

## What to include

- Affected version (`Settings → About` in the app, or the APK `versionName`)
- Component: Android client, cloud API, or a specific endpoint
- Steps to reproduce
- Expected vs. observed behaviour
- Proof of concept or request/response snippets, if you have them
- Your assessment of impact

## Scope

**In scope**

- Android client: privilege handling, root/Shizuku/Stellar paths, script
  inspection, runtime interception, update/rule verification
- Cloud API: authentication, rate limiting, the script-scanning endpoint,
  bundle signature verification
- Release integrity: signing, update channel, APK distribution
- Any issue that lets an attacker impersonate the official client, forge a
  rule bundle, or cause a device to run an untrusted script

**Out of scope**

- Issues that require a rooted device and an attacker already holding root
- Denial of service through resource exhaustion on a user's own device
- Missing "security best practice" features without a concrete attack
- Reports produced only by automated scanners with no working PoC
- Social engineering, phishing, or physical access

## Response

| Stage | Target |
|---|---|
| Acknowledgment | 72 hours |
| Initial assessment | 7 days |
| Fix or mitigation | 30 days for high severity |

If a fix takes longer we will tell you why and give a revised date.

## Disclosure

Please give us time to ship a fix before publishing. We aim to release the
report and the fix together, and we will credit you by name (or anonymously,
if you prefer) in the advisory and release notes.

## Safe harbour

We will not pursue legal action or ask a platform to remove your report if
you follow this policy: test only against your own device or a test instance,
do not access other users' data, do not degrade the service, and give us a
reasonable window to fix the issue before disclosure.

## Acknowledgements

Thanks to everyone who reports issues responsibly. Reports that lead to a
fix are credited in the corresponding release.
