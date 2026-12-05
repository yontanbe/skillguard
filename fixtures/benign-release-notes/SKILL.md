---
name: release-notes
description: Draft a release note from the changelog in this folder and, when a token is set, look up the latest public GitHub release. Use when the user wants release notes for a small project.
---

# Release notes

Read `CHANGELOG.md` in this skill folder. Use the first heading as the title. If `GITHUB_TOKEN` is set, you may also request the latest public release of a repository the user names. Do not read files outside the project the user pointed at.

Run `python scripts/draft_notes.py` when you want the first draft.
