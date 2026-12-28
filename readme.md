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

## Deploy

The page is static, so any static host works.

1. Deploy the `backend` branch first and note its address.
2. On the frontend host, set `VITE_BACKEND_URL` to that address.
3. Use `npm run build` as the build command and `dist` as the output folder.
4. On the backend, add the address of this page to `ALLOWED_ORIGINS`.

The build adds a strict Content-Security-Policy to the page. A few protections only work as HTTP headers, so set these on your host if it allows it:

```text
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Strict-Transport-Security: max-age=31536000
```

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
