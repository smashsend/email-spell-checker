# Releasing

Releases are published from GitHub Actions (`.github/workflows/release.yml`)
using npm Trusted Publishing. No npm token exists anywhere: not on a laptop and
not in GitHub secrets. Every release carries a provenance attestation that links
it to the exact commit and workflow run.

## Cutting a release

1. Bump `version` in `package.json` on `main` (for example `1.13.1`) and merge.
2. Tag and push the tag:
   ```sh
   git tag v1.13.1
   git push origin v1.13.1
   ```
3. Open the run in the **Actions** tab and approve the `npm-publish` deployment.
4. Check the result:
   ```sh
   npm view @zootools/email-spell-checker dist.attestations
   ```
   The npm package page should show "Built and signed on GitHub Actions".

The workflow refuses to publish if the tag does not match `package.json`.

## One-time setup (done in the npm and GitHub web UIs)

1. **GitHub environment.** Go to Repo → Settings → Environments → New
   environment, name it `npm-publish`, add yourself under **Required
   reviewers**, and limit deployment to tags matching `v*.*.*`.
2. **npm trusted publisher.** Go to npmjs.com → `@zootools/email-spell-checker`
   → Settings → Trusted Publisher → GitHub Actions, and enter:
   - Organization or user: `smashsend`
   - Repository: `email-spell-checker`
   - Workflow filename: `release.yml`
   - Environment: `npm-publish`
3. **Do the first CI release**, then confirm the provenance badge appears.
4. **Lock it down.** Go to npmjs.com → package → Settings → Publishing access
   and choose **"Require two-factor authentication and disallow tokens"**.
   After this, only the workflow above can publish.
5. **Remove old tokens.** Go to npmjs.com → Access Tokens and delete every
   token. Remove the `_authToken` line from `~/.npmrc`.

## Emergency manual publish

Only use this if CI is unavailable. Run `npm login` (2FA), then
`npm ci && npm test && npm run build && npm publish`, then `npm logout`.
Don't leave a token on disk.
