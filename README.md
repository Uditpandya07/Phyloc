<div align="center">
  <img src="public/favicon.svg" width="72" alt="" />
  <h1>Phyloc</h1>
  <p><strong>Find out if an email address can be trusted</strong><br />A <a href="https://phishx-app.vercel.app/">PhishX</a> product</p>
  
  <p>
    <a href="#-key-features">Features</a> •
    <a href="#-architecture--technology-stack">Architecture</a> •
    <a href="#installation">Installation</a> •
    <a href="#-how-an-address-is-scored">Scoring</a> •
    <a href="#-api-reference">API reference</a>
  </p>

  <p>
    <img alt="License" src="https://img.shields.io/badge/license-MIT-blue.svg" />
    <img alt="Version" src="https://img.shields.io/badge/version-0.2.0-brightgreen.svg" />
    <img alt="Node" src="https://img.shields.io/badge/node-%3E%3D%2020.12-green.svg" />
    <img alt="React" src="https://img.shields.io/badge/react-18.3.1-blue.svg" />
  </p>
</div>

---

## 📖 Overview

**Phyloc** (formerly Truemail) checks an email address against ten sources and scores it from 0 to 100. It says which source counted for how much, whether the address was leaked and in which breaches. PhishX checks links, Phyloc checks senders.

A React frontend and a Node.js backend with no runtime dependencies of its own.

![The overview page: a field of crystals, one for each checked address, coloured by verdict](docs/overview.jpg)

![A report: the shield split into one facet per source, next to what each source found](docs/report.jpg)

*Both screenshots use made-up example data.*

## ✨ Key Features

- **Single and bulk checks**: watch each source answer live, or check up to 250 addresses in one go. Words and sentences are refused, not scored.
- **A score you can read**: the Phyloc shield is cut into one facet per source, sized by its share of the score and coloured by what it found.
- **Breach answers**: "Was this address leaked?" and "Was it in the LinkedIn breach?", with dates and the kinds of data exposed. Never the data itself.
- **History, export and reports**: search every check, export CSV, JSON or a text log, and download a printable report.
- **API keys**: create, revoke and replace keys for use from your own code.
- **Audit log**: every sensitive action is recorded.
- **No database to set up**: everything is kept in `data/db.json`.

## 🛠 Architecture & Technology Stack

### Frontend
- **Framework**: [React 18](https://react.dev/) configured with [Vite](https://vitejs.dev/)
- **Styling**: Vanilla CSS in `src/styles/`, with every colour in `tokens.css`. Dark by default, with a light theme.
- **Routing**: React Router (`react-router-dom`)
- **Motion**: Framer Motion and CSS, both switched off for people who prefer reduced motion
- **Charts**: hand-written SVG, no chart library

### Backend
- **Runtime**: [Node.js](https://nodejs.org/) (Native HTTP Server)
- **Database**: Flat-file JSON Store (`data/db.json`)
- **Security**: In-memory rate limiting, secure password hashing (`pbkdf2Sync`).

## 🚀 Getting Started

Follow these instructions to get a copy of the project up and running on your local machine for development and testing purposes.

### Prerequisites

- Node.js 20.12 or higher
- npm or yarn

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/Uditpandya07/Phyloc.git
   cd Phyloc
   ```

2. **Install dependencies:**
   ```bash
   npm install
   ```

3. **Start the Backend API Server:**
   ```bash
   npm run dev:server
   ```
   *The backend runs on `localhost:3000` by default. The first run creates `data/db.json` with one admin account. Set `ADMIN_EMAIL` and `ADMIN_PASSWORD` in `.env` first, or use the random password it prints once.*

4. **Start the Frontend Vite Server:**
   ```bash
   npm run dev
   ```

### Production Build

To build the application for production:
```bash
npm run build
npm start
```
This compiles the frontend into `dist/` and serves the app and the API from the same Node server.

### Docker

```bash
docker build -t phyloc .
docker run -p 3000:3000 --env-file .env -e HOST=0.0.0.0 -v phyloc-data:/app/data phyloc
```

Accounts, keys and history live in `/app/data`. On any host, keep that folder on a persistent disk. Without one, every restart starts from an empty database.

### Render

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Uditpandya07/Phyloc)

`render.yaml` sets everything up and asks for the admin email and password. Two things to know:

- The free plan has no disk, so accounts, keys and history are lost on every restart and after 15 idle minutes. `render.yaml` shows what to change to keep them.
- Render blocks outgoing port 25, so Phyloc cannot ask a mail server whether a mailbox exists. The other checks work.

### Settings

Copy `.env.example` to `.env`. Everything except the admin password is optional.

| Variable | What it does |
| --- | --- |
| `PORT`, `HOST` | Where the server listens. `127.0.0.1:3000` by default, and `0.0.0.0` in the Docker image. |
| `CLIENT_IP_HEADER` | Only behind a proxy: the header it puts the visitor's address in, so each visitor gets their own rate limit. |
| `PHYLOC_DATA_DIR` | Folder for `db.json`. `data/` by default. |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | The admin account. PhishX uses the same two names, so give both the same values to share one sign-in. Changing them later updates the account at the next start. |
| `EMAILREP_API_KEY` | Turns on EmailRep, which no longer answers without a key. |
| `SPAMHAUS_DQS_KEY` | Adds the Spamhaus domain blocklist. The key is free from Spamhaus. |

### Tests

```bash
npm test
```

They run offline. No address leaves your machine.

## 📂 Directory Structure

```text
phyloc/
├── data/db.json                 # Database, created on the first run
├── public/                      # Static files
├── server/
│   ├── index.js                 # HTTP server, routes, rate limits, HTML report
│   └── lib/
│       ├── address.js           # What counts as an email address (shared with the page)
│       ├── breaches.js          # Merges both breach sources (shared with the page)
│       ├── intelligence.js      # Asks every source and builds the result
│       ├── scoring.js           # Weights, ceilings and verdicts
│       ├── scoring-v1.js        # Earlier scoring, kept to explain old reports
│       ├── patterns.js          # What the name and domain ending give away
│       ├── store.js             # Database, sessions, audit log
│       └── enrichers/           # One file per source
├── src/
│   ├── App.jsx                  # Routes
│   ├── pages/                   # One file per page
│   ├── components/              # Shield, crystal field, tables, charts, forms
│   ├── lib/                     # API client, session, formatting
│   └── styles/                  # tokens, base, shell, components, pages
└── tests/                       # Engine and API tests
```

## 🧠 Core Systems

### 1. Intelligence Engine (`server/lib/intelligence.js`)
See [How an address is scored](#-how-an-address-is-scored).

### 2. Custom API Router (`server/index.js`)
- Rate limits per minute: `public` 30, `session` 300, `auth` 10, `lookup` 60.
- Serves API routes (`/api/auth`, `/api/lookups`, `/api/bulk-jobs`, etc.) alongside static files.

### 3. Data Store (`server/lib/store.js`)
Synchronous JSON database handling CRUD for `users`, `sessions`, `apiKeys`, `lookups`, `bulkJobs`, and `auditLogs`.

## 🎯 How an address is scored

| Source | Share | What it looks at | What it receives |
| --- | --- | --- | --- |
| Mail servers | 20% | MX, SPF, DMARC, and whether the mailbox exists | The domain. The mail server itself sees the address |
| Threat feeds | 17% | Phishing and malware lists of Cloudflare and Quad9, plus Spamhaus with a key | The domain |
| Domain age | 13% | Registration date from the registry (RDAP) | The domain |
| Spam reports | 12% | StopForumSpam | An MD5 hash of the address |
| Lookalike check | 10% | Borrowed names such as `paypa1.com` or `paypal-secure.com` | Nothing, runs here |
| Disposable lists | 10% | 12,741 known domains, 89 mail servers used only by them, then DeBounce or Kickbox | The domain |
| Address pattern | 6% | Random names, throwaway words, abused domain endings | Nothing, runs here |
| LeakCheck | 4% | Known breaches | The address |
| XposedOrNot | 4% | Known breaches | The address |
| EmailRep | 4% | Reputation, only with a key | The address |

A source that does not answer is left out and the others fill its share. Some findings set a ceiling whatever the average says:

| Finding | Highest score |
| --- | --- |
| On a phishing or malware list | 5 |
| Mailbox does not exist | 12 |
| Disposable, or often reported for spam | 14 |
| Imitates a well-known name | 20 |
| No mail server | 25 |
| Domain under 30 days old | 34 |
| Reported for spam a few times | 45 |
| Domain under 120 days old, or close to a well-known name | 54 |

Verdicts: `Safe` from 80, `Low Risk` from 55, `Caution` from 35, `High Risk` from 15, `Critical Risk` below that. Being in a breach lowers a score only a little, because it happened to the owner and says nothing about their intent.

### Measured accuracy

December 2026. Flagged means a score below 55. These are addresses the rules were not tuned on.

| Group | Addresses | Before | Now |
| --- | --- | --- | --- |
| Attacker domains confirmed by CERT Polska that can receive mail | 69 | 0% | 100% |
| Domains from a phishing URL feed that can receive mail | 79 | 0% | 25% |
| Domains from that feed without a mail server | 19 | 95% | 100% |
| Addresses reported to StopForumSpam | 45 | 0% | 100% |
| Throwaway domains missing from our own list | 100 | 1% | 66% |
| Legitimate addresses wrongly flagged | 215 | 0% | 1% |

Read these with care:

- **CERT Polska**: every one was caught by the threat feeds, which may use the same list. With the feeds switched off, 43% were caught.
- **Phishing URL feed**: of the 48 misses with a known age, 47 were over a year old and half were over 12. Many look like ordinary business sites that were broken into, not domains an attacker registered.
- **StopForumSpam**: the group was drawn from the same service that catches it, so 100% shows that the lookup works, not how much spam it finds.
- **Throwaway domains**: DeBounce had reached its limit during the test and gave no answers. That mostly explains the old 1%. The 66% uses Kickbox in its place.
- **Not measured**: the breach sources, and asking mail servers about a mailbox.

## 🔌 API reference

Send a session token as `Authorization: Bearer …` or a key as `X-API-Key`.

| Route | What it does |
| --- | --- |
| `POST /api/lookups` | Checks `{ "email": "…" }`. Add `"fresh": true` to skip the 24-hour cache, or `Accept: application/x-ndjson` to get each source as it answers. Anything that is not an address gets a 400. |
| `GET /api/lookups` | Your checks |
| `GET /api/lookups/:id` | One check in full |
| `GET /api/lookups/:id/report` | The same as a printable HTML page |
| `POST /api/bulk-jobs` | Checks `{ "emails": […] }`, up to 250. `skipped` lists the entries that are not addresses. |
| `GET /api/bulk-jobs/:id` | Progress and results |
| `POST /api/api-keys`, `DELETE /api/api-keys/:id`, `POST /api/api-keys/rotate` | Create, revoke, or replace all keys |
| `GET /api/breaches` | Every breach on record. Public. |
| `GET /api/providers` | Which sources are connected. Public. |

## 🧑‍💻 Developer Notes

- **Data Layer**: The system operates purely on synchronous JSON reading/writing. **Do not** introduce ORMs (Prisma, Sequelize) or SQL databases unless a major refactor is explicitly requested.
- **Security Scope**: Any new sensitive features must append events to `auditLogs`.
- **Rate Limiting**: When adding new API routes in `server/index.js`, map them to an appropriate rate-limiting profile in `selectRateProfile`.
- **Styling**: The UI relies on traditional CSS (`src/styles/`). Do not assume utility frameworks like Tailwind or Bootstrap are available unless added.

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
