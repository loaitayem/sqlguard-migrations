# Polar.sh License & VS Code Marketplace Setup (SQLGuard)

Do these steps once, in the same publisher account and Polar.sh organization used for the other extensions. Nothing in this build uses real ids yet: three placeholders are intentionally left in `src/core/license.js` and Pro stays locked (fail-closed) until you replace them. Do not invent ids.

## Step 1 — Create the Pro product on Polar.sh

1. Polar.sh Dashboard -> **Products** -> **Create Product**:
   - Name: `SQLGuard Pro (Lifetime License)`
   - Pricing: one-time purchase, **$19 USD**
   - Benefit: **License Keys** (prefix `SQLG`, no expiration, activations not required; SQLGuard validates keys with `/validate` only)
2. Copy the **Organization ID** (UUID) from Polar.sh -> Settings -> General.
3. Create a **Checkout Link** for the product and copy its HTTPS URL.
4. Each extension validates its own key against its own product, so create this product separately from the other extensions' products.

## Step 2 — Replace the placeholders

In `src/core/license.js`:

| Constant | Placeholder to replace | With |
| --- | --- | --- |
| `DEFAULT_ORGANIZATION_ID` | `'POLAR_ORG_ID_PLACEHOLDER'` | your Polar organization UUID |
| `DEFAULT_BENEFIT_ID` | `'POLAR_BENEFIT_ID_PLACEHOLDER'` | the License Keys benefit UUID of this product (sent as `benefit_id`; a key of any other benefit is refused) |
| `DEFAULT_CHECKOUT_URL` | `'https://polar.sh/checkout/POLAR_CHECKOUT_PLACEHOLDER'` | your Polar checkout link |

In `package.json`, replace `"publisher": "your-publisher-id"` with your Marketplace publisher id (and add `repository` / `bugs` URLs if you have a public repo).

The license constants are compiled in (never a user setting) so a user cannot point validation at a local stub. The request body is exactly `{ "key": "...", "organization_id": "..." }` sent to `https://api.polar.sh/v1/customer-portal/license-keys/validate`.

Then re-run the checks and rebuild:

```bash
node --test test/*.test.mjs
node scripts/pack-vsix.mjs
unzip -t dist/sqlguard-migrations-1.0.0.vsix
node scripts/hygiene.mjs
```

(`test/license-extension.test.mjs` asserts that the constant names and placeholder strings documented here match `src/core/license.js`. After you inject real ids the pre-publish placeholder test is the one that flips.)

## Step 3 — Publish

- Browser: `https://marketplace.visualstudio.com/manage` -> your publisher -> **New extension** -> Visual Studio Code -> upload `dist/sqlguard-migrations-1.0.0.vsix`.
- or CLI: `npx @vscode/vsce publish --packagePath dist/sqlguard-migrations-1.0.0.vsix`

## Post-publish checklist

1. Install from Marketplace search (`SQLGuard`). Open a `.sql` file containing `CREATE INDEX idx ON users (email);`: a squiggle appears with no key.
2. Hover a flagged line: rule, lock level and help text appear.
3. Buy or generate one test key, run `SQLGuard: Activate / Manage Pro License`, confirm the status bar shows `SQLGuard Pro`, then run `SQLGuard: Audit All Workspace SQL Files (Pro)`.
4. Revoke the test key in Polar.sh so test usage is not counted as revenue.
