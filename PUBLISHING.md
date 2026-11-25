# Publishing PraisonAI MCP Server (`praisonai-mcp`)

This follows the exact same release & WordPress.org SVN deployment workflow used for **Praison SEO WordPress (`~/seo-wordpress`)**, plus privacy protection (no personal email) and initial WordPress.org submission packaging.

---

## 1. Git Privacy Check (No Personal Email)

This repository is pre-configured with GitHub's privacy noreply address so your personal email never appears in Git commits:

```bash
git config user.name "MervinPraison"
git config user.email "454862+MervinPraison@users.noreply.github.com"
```

`./release.sh` automatically aborts if `git config user.email` is not a `@users.noreply.github.com` or `@users.noreply.gitlab.com` address.

---

## 2. Publish to GitHub (or GitLab)

```bash
# Create GitHub repository and push (using gh CLI)
gh repo create MervinPraison/praisonai-mcp-wp --public --source=. --remote=origin --push
```

---

## 3. Initial Submission to WordPress.org Plugin Directory (One-Time)

Because `praisonai-mcp` is a brand-new plugin slug on WordPress.org, WordPress.org requires a one-time initial review upload before SVN access is granted:

1. Build the clean submission ZIP (automatically strips `.git`, `.distignore`, `.gitignore`, `tests/`, `*.sh`, `README.md`, `AGENTS.md`, `PUBLISHING.md`, `composer.json`):
   ```bash
   ./build-zip.sh
   ```
   Output: `dist/praisonai-mcp-1.0.0.zip`

2. Upload `dist/praisonai-mcp-1.0.0.zip` at:
   **https://wordpress.org/plugins/developers/add/**
   (Sign in with your `mervinpraison` WordPress.org account).

3. Once WordPress.org approves `praisonai-mcp`, you will receive SVN access to:
   `https://plugins.svn.wordpress.org/praisonai-mcp`

---

## 4. Automated WordPress.org Releases (Identical to `seo-wordpress`)

After WordPress.org approves the plugin:

1. Add two GitHub repository secrets in **Settings → Secrets and variables → Actions**:
   - `SVN_USERNAME` = `mervinpraison`
   - `SVN_PASSWORD` = your WordPress.org SVN password
2. (Optional) Add WordPress.org banner/icon/screenshot PNGs inside `assets-wporg/` (`icon-256x256.png`, `banner-772x250.png`, `banner-1544x500.png`, `screenshot-1.png`..`screenshot-5.png`).
3. For every new release, bump `Version:` in `praisonai-mcp.php` (single source of truth) and run:
   ```bash
   ./release.sh --dry-run
   ./release.sh
   ```

`release.sh` automatically runs PHP lint + tests, rebuilds the ZIP, syncs `readme.txt`, commits, tags `vX.Y.Z`, pushes to GitHub, creates a GitHub Release, and triggers `.github/workflows/deploy.yml` (`10up/action-wordpress-plugin-deploy@stable`) to publish directly to WordPress.org SVN using `.distignore`.
