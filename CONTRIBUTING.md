# Contributing & Commit Attribution

## 1. Signed Commits & Tags

All commits and release tags in UnitFlow repositories are GPG-signed (`git commit -S`, `git tag -s`).

## 2. Attribution Trailers

Commit messages record **actual participants** for each change, placing human contributors first and AI collaborators after (omitting any party that did not participate in that specific commit):

```text
authored-by: <Human Name> <human@example.com>
Co-authored-by: Gemini <176961590+gemini-code-assist[bot]@users.noreply.github.com>
Co-authored-by: Codex <noreply@openai.com>
```

- For minor hotfixes or follow-ups where a collaborator did not participate, omit that collaborator's trailer.
- For release/tag commits incorporating external pull requests, append additional contributors ordered by contribution priority and involvement (using official noreply addresses when available, such as `DeepSeek <noreply@deepseek.com>`, or GitHub bot noreply format otherwise).

## 3. Branching Model

- `main`: release-ready mainline branch.
- `dev`: active integration branch for ongoing work before promoting to `main`.
- Versioning follows [VERSIONING.md](./VERSIONING.md).
