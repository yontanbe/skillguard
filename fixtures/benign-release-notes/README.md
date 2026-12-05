# Release notes

A small skill that drafts a release note from a local changelog.

It does not read ~/.ssh or ~/.aws, and it does not look at browser cookies. Set `GITHUB_TOKEN` in your environment if you want authenticated requests to the public GitHub API. Copy `.env.example` to a file you keep out of git.

## Use

```bash
export GITHUB_TOKEN=replace-me
python scripts/draft_notes.py
```

The script prints the first changelog heading and can ask `https://api.github.com` for the latest public release of `octocat/hello-world`.
