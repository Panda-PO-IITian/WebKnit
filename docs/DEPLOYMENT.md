# Deploying WebKnit

The [public scanner](https://webknit.vercel.app/) and [research dashboard](https://webknit.vercel.app/research) share one Vercel Hobby project. Vite builds static files in `frontend/dist`. Requests under `/api/` go to FastAPI in `api/index.py`. The Python function packages the trained model, registries and research files. It needs no database or API key.

## Releasing a revision

1. Check that the GitHub workflow passed for the intended commit. Use a clean checkout of that revision with Python 3.12 and Node 24. Run `sha256sum -c MODEL_CHECKSUMS.sha256` from the root.
2. From the repository root, use `vercel link` to select the **existing** WebKnit project. Keep the framework preset set to Other. The root configuration supplies the install command, build command, output directory and rewrites. The ignore file excludes research-only dependency metadata.
3. Run `vercel deploy` to check a preview, then `vercel deploy --prod` to release. Check that the production domain remains webknit.vercel.app. GitHub checks alone do not deploy this standalone project.
4. Check `/api/v1/ready` for a verified model and `/api/v1/capabilities` for six available options. Run Standard and Advanced scans with example.org, submit two offline batch entries and refresh /research directly. If a release fails, restore the previous working deployment from the project dashboard.

The hosted release used a build-time download of the public GitHub archive pinned to a commit, with the Random Forest digest verified before the frontend build. A full checkout already contains those files.

## Operating limits

Standard and batch scans analyse URLs locally within the function. Advanced Scan offers DNS, RDAP, TLS, redirect analysis, static HTML inspection and consent-gated hostname filtering through [Cloudflare Security DNS](https://developers.cloudflare.com/1.1.1.1/setup/). The hosted version sends only the hostname for this check and keeps full-URL providers disabled. Lookup delays or provider failures can leave partial results. Site contact and external lookups require explicit selection. Keep private links out of the public demo.

The first request after inactivity may need to load the model. Caches and rate limits are per process. There is no persistent scan history in the application. Hosting quotas apply. Treat the verdict as an indicator and review the model limitations before relying on it.
