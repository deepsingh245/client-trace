# client-trace demo

A demo page for the [client-trace](https://www.npmjs.com/package/client-trace) library. It opens with a live check of how the page sees you, followed by tabs with a demo of each feature, its result and its code. The fonts are part of the build, so the page loads nothing from other websites.

| Group           | Demos                                                                     |
| --------------- | ------------------------------------------------------------------------- |
| Live panel      | Visitor detection while you move, click and type, and an AI agent example |
| Visitor         | Server opinion, trap for form bots, device fingerprint                    |
| Page monitoring | Script inventory, security headers, policy violations, changed storage    |
| Signing         | Signed requests, signed data, session token, encrypted data               |
| Integrity       | File integrity, replaced network functions                                |
| Network         | Proxy headers, slow connection steps                                      |
| Full report     | Every check in one object                                                 |

Many demos have a second button that simulates an attack. Those results are labelled "Simulated".

## Run it

You need Node.js 22.12 or newer.

```bash
npm install
npm run dev
```

Open http://localhost:3000. The signing, file and network demos also need the server from the `backend` branch, running on port 5000. Without it, the page says so and the other demos still work.

Policy violations only work in the built page, because the development server needs inline code:

```bash
VITE_BACKEND_URL=http://localhost:5000 npm run build
npm run preview
```

In PowerShell, run `$env:VITE_BACKEND_URL = 'http://localhost:5000'` first, then `npm run build`.

## Setting

| Name               | Meaning                                                                                                            |
| ------------------ | ------------------------------------------------------------------------------------------------------------------ |
| `VITE_BACKEND_URL` | Address of the backend, for example `https://api.example.com`. Read when you build, so build again after a change. |

In development it defaults to `http://localhost:5000`. A build without it shows a warning, and the demos that need the backend will not work.

## Deploy on Vercel

The `frontend` and `backend` branches need one Vercel project each, both connected to this repository. Set up the backend first, as described in its README.

1. Import the repository as a new project with the framework "Vite". The first deployment uses the `main` branch, so ignore its result.
2. In **Settings > Environments > Production > Branch Tracking**, choose `frontend`.
3. Add the environment variable `VITE_BACKEND_URL` for Production, with the address of the backend project.
4. In **Settings > Build and Deployment > Ignored Build Step**, enter `[ "$VERCEL_GIT_COMMIT_REF" != "frontend" ]`, so other branches are not built.
5. Push to the `frontend` branch to deploy.
6. Check that `ALLOWED_ORIGINS` on the backend is the address of this page.

## Deploy on another static host

Set `VITE_BACKEND_URL`, build with `npm run build` and publish `dist`.

The build adds a strict Content-Security-Policy to the page. Some protections only work as HTTP headers. `vercel.json` sets them on Vercel. On another host, set the same ones there.

The security headers demo shows which of them arrive.

## Test

```bash
npm run test:browser
```

Builds the page and tests it against the real backend in Chrome and Edge, whichever are installed. It expects the `backend` branch in `../backend`, with its packages installed. Use `BACKEND_DIR` for another folder, and `SCREENSHOT_DIR` to save screenshots.

## Add a demo

Add an object to a file in `src/demos/`. `createDemo` in `src/ui.js` describes the fields. Show text with `el()`, never with `innerHTML`, which the page's policy blocks.

## Privacy and limits

- Nothing about your behavior is recorded until you press Start. The library keeps counts and timings, not the text you type.
- The line in the practice area is only drawn in your tab.
- Visitor detection is an estimate, not proof. Tests use scripted browsers, not real people or real AI agents.
- Checks in the browser can be faked. Make important decisions on your server.
