# client-trace demo server

The backend for the [client-trace](https://www.npmjs.com/package/client-trace) demo page, which is in the `frontend` branch. It checks signed requests, signed data, session tokens and encrypted data, and serves the test files.

It is a demo and an example to learn from, not a ready-made service.

## Run it

You need Node.js 20 or newer.

```bash
npm install
npm start
```

The server runs at http://localhost:5000 and accepts requests from http://localhost:3000. Use `npm run dev` to restart it on every change, and `npm test` to run the tests.

## Settings

| Name              | Default                 | Meaning                                                                                                    |
| ----------------- | ----------------------- | ---------------------------------------------------------------------------------------------------------- |
| `PORT`            | `5000`                  | Port to listen on. Most hosts set it for you.                                                              |
| `ALLOWED_ORIGINS` | `http://localhost:3000` | Websites that may call the server, separated by commas. Without a path: `https://user.github.io`.          |
| `PUBLIC_URL`      | none                    | Public address of this server. Required when `NODE_ENV=production`, because signatures cover the full URL. |
| `TRUST_PROXY`     | `0`                     | Number of trusted proxies in front of the server. Often `1` on a hosting platform. Used for rate limits.   |
| `SESSION_SECRET`  | random                  | At least 32 characters. Signs session IDs. Required in production, and the same for every instance.        |

On Vercel, `PUBLIC_URL` and `SESSION_SECRET` are always required. Create a secret with:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

`.env.example` lists the settings too. To use a local file, copy it to `.env` and run `node --env-file=.env server.js`.

## Deploy on Vercel

The `frontend` and `backend` branches need one Vercel project each, both connected to this repository.

1. Import the repository as a new project with the framework "Other". The first deployment uses the `main` branch, so ignore its result.
2. In **Settings > Environments > Production > Branch Tracking**, choose `backend`.
3. Add these environment variables for Production:
   - `PUBLIC_URL`: the production address of this project
   - `ALLOWED_ORIGINS`: the production address of the frontend project
   - `TRUST_PROXY`: `1`
   - `SESSION_SECRET`: a new secret
4. In **Settings > Build and Deployment > Ignored Build Step**, enter `[ "$VERCEL_GIT_COMMIT_REF" != "backend" ]`, so other branches are not built.
5. Push to the `backend` branch to deploy.
6. Open `/api/health`. It should answer `{"status":"ok"}`.

`vercel.json` sends every `/api/` request to `api/index.js`. After changing an environment variable, deploy again.

## Deploy on a Node.js host

1. Create a service from this branch. Build command: `npm ci`. Start command: `npm start`.
2. Set `NODE_ENV=production`, `PUBLIC_URL`, `ALLOWED_ORIGINS`, `TRUST_PROXY` and `SESSION_SECRET`.

Check how many proxies your host uses. If `TRUST_PROXY` is too low, all visitors share one rate limit. If it is too high, visitors can fake their address.

## Endpoints

| Endpoint                                                 | Purpose                                                                                   |
| -------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `GET /api/health`                                        | Shows that the server is running                                                          |
| `POST /api/session`                                      | Registers the browser's public key, returns a session ID, a random secret and a hashed IP |
| `GET /api/integrity/bundle`, `/bundle-tampered`, `/hash` | A test file, a changed copy, and the expected SHA-256 hash                                |
| `GET /api/network/proxy`                                 | Adds proxy headers when called with `?simulate=true`                                      |
| `GET /api/network/timing`                                | A small response for timing checks                                                        |
| `POST /api/verify/request`                               | Checks a proof from `createRequestSigner()`                                               |
| `POST /api/verify/payload`                               | Checks data from `signPayload()`                                                          |
| `POST /api/verify/token`                                 | Checks a token from `generateSessionToken()`                                              |
| `POST /api/verify/decrypt`                               | Decrypts data from `encryptTelemetry()`                                                   |
| `POST /api/visitor`                                      | Adds server signals to a `detectVisitor()` verdict, suggests `allow` or `extra-check`     |
| `POST /api/reports`                                      | Accepts policy reports, checks that they are JSON, and discards them                      |

`POST /api/session` and `/api/verify/request` need the proof in the `X-Request-Proof` header. All `/api/verify/*` endpoints need the session ID in `X-Session-Id`. Checks answer with `{ "valid": true }` or `{ "valid": false, "reason": "..." }`. Other errors answer with `{ "error": "..." }`.

## Limits

- Requests: 300 per minute for each address, 20 for new sessions and 30 for decryption.
- Body size: 100 KB, and 2 MB for decryption.
- Sessions: 30 minutes. They are not stored, so they cannot be ended early.
- Used nonces and request counts are kept in memory, separately for each instance. With several instances, as on Vercel, a repeated request can be accepted once by each, and the request limits are not exact.

## Before you use this in a real app

- Keep used nonces and request counts in shared storage such as Redis, so replay protection works with several instances.
- Register the browser's key when someone signs in. Here, anyone can open a session.
- Prefer signed requests over signed data. Any script on the page can read the session secret, but not the private key.
- A visitor result comes from the browser and can be faked. Use it to ask for an extra check, not to block people.
