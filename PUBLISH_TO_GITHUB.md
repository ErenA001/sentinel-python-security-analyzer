# Publish Sentinel v0.8.2 to the existing GitHub repository

This release updates the existing repository; it does not create a new project or repository.

Repository: https://github.com/ErenA001/sentinel-python-security-analyzer

## 1. Clone the existing repository

Run from a folder where you want the Git working copy to live:

```bash
git clone https://github.com/ErenA001/sentinel-python-security-analyzer.git sentinel-github-update
```

## 2. Copy the v0.8.2 project files into that clone

Assuming the downloaded and extracted v0.8.2 folder is `~/Downloads/sentinel-python-security-analyzer-main`, run:

```bash
rsync -av \
  --exclude='.git/' \
  --exclude='.env' \
  --exclude='.venv/' \
  --exclude='venv/' \
  --exclude='node_modules/' \
  --exclude='frontend/dist/' \
  --exclude='instance/' \
  --exclude='*.sqlite3' \
  --exclude='__pycache__/' \
  --exclude='.pytest_cache/' \
  "$HOME/Downloads/sentinel-python-security-analyzer-main/" \
  "$HOME/Downloads/sentinel-github-update/"
```

The command deliberately excludes credentials, local databases, virtual environments and build artifacts. Review the destination before committing.

## 3. Review, commit and push

```bash
cd "$HOME/Downloads/sentinel-github-update"
git status --short
git diff --stat
git add -A
git commit -m "Release Sentinel v0.8.2: readable presentation and AI scan summaries"
git push origin main
```

If Git reports that the default branch is not `main`, use the branch shown by `git branch --show-current` and push that branch instead. Review the diff and confirm no `.env` file or API key is staged before pushing.

## NVIDIA key safety

Never commit `.env` or paste `NVIDIA_API_KEY` into source code, README files, screenshots, reports or chat. The repository includes only `.env.example`; each user must create their own local `.env`. The `.gitignore` excludes `.env`.
