# Davis Agent Site (Cloudflare Workers + Static Assets)

Website & TikTok Content Posting API integration for `https://davis-agent.io.vn/`.

## Structure
- `wrangler.jsonc` — Cloudflare Workers configuration (`run_worker_first: ["/api/*"]`, static files in `./public`)
- `src/index.js` — Cloudflare Worker handling:
  - `GET /api/auth/tiktok` — Real redirect to `https://www.tiktok.com/v2/auth/authorize/`
  - `GET /api/callback` — Exchanges OAuth `code` for tokens & stores AES-GCM encrypted `HttpOnly` session cookie
  - `POST /api/auth/logout` — Clears session cookie and attempts token revoke
  - `GET /api/me` — Calls real TikTok `/v2/user/info/` (`user.info.basic`) & `/v2/post/publish/creator_info/query/` (`video.publish`)
  - `POST /api/publish/init` — Initializes Direct Post (`/v2/post/publish/video/init/`) or Draft Upload (`/v2/post/publish/inbox/video/init/`)
  - `PUT /api/publish/upload` — Streams video chunks to TikTok `upload_url` (avoids browser CORS issues)
  - `POST /api/publish/status` — Polls `/v2/post/publish/status/fetch/`
  - `GET /api/health` — Quick check whether secrets are configured
- `public/` — Static HTML pages, logo, and TikTok domain verification files (`tiktok*.txt`)
  - Removed the old mock `oauth.html` popup.
  - Updated `metaldeadra.io.vn` references to `davis-agent.io.vn`.

## Required Cloudflare Worker Secrets
In **Cloudflare Dashboard → Workers & Pages → `davis-agent-site` → Settings → Variables and Secrets**:

1. `TIKTOK_CLIENT_KEY` *(Secret or Text)*: `awpfetijp6y34fwr`
2. `TIKTOK_CLIENT_SECRET` *(Secret)*: Copy from TikTok Developer Portal (`Client secret A`).
3. `SESSION_SECRET` *(Secret, optional)*: Any random 32+ char string (defaults to `TIKTOK_CLIENT_SECRET` if omitted).
4. `TIKTOK_SCOPES` *(Text, optional)*: Defaults to `user.info.basic,video.publish,video.upload`.
   - If you remove `video.upload` in TikTok Portal, set this to `user.info.basic,video.publish`.

## TikTok Developer Portal Check
- Redirect URI must include: `https://davis-agent.io.vn/api/callback` (already configured in your portal).
- Before recording the demo video for an unaudited app, switch your test TikTok account to **Private** (Direct Post only allows `SELF_ONLY` on private accounts before audit).
