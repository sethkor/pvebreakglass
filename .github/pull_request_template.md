## What and why

<!-- What this changes, and the issue it fixes (Fixes #N). A change to the code check, the lockout, the replay rule,
the certificate options or the announcements says why, here and in the README. -->

## Checklist

- [ ] One change, with its tests and docs in the same pull request
- [ ] CI passes: shellcheck, Python compile and ruff, the tests on Python 3.11 and 3.13, the site-data scan and zizmor
- [ ] `tools/scan-site-data.sh --history --allow tools/site-data-allow .` is clean, with your own denylist too
      (`tools/denylist.example`)
- [ ] No addresses, host or node names, keys, tokens or other personal details in the code, tests or this description
