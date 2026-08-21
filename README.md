<div align="center">
  <h1>🧬 PhyloC</h1>
  <p><strong>Advanced Email Intelligence, Validation, and Threat Detection Platform</strong></p>
  
  <p>
    <a href="#features">Features</a> •
    <a href="#architecture">Architecture</a> •
    <a href="#installation">Installation</a> •
    <a href="#api-reference">API Reference</a> •
    <a href="#contributing">Contributing</a>
  </p>

  <p>
    <img alt="License" src="https://img.shields.io/badge/license-MIT-blue.svg" />
    <img alt="Version" src="https://img.shields.io/badge/version-0.1.0-brightgreen.svg" />
    <img alt="Node" src="https://img.shields.io/badge/node-%3E%3D%2018.0.0-green.svg" />
    <img alt="React" src="https://img.shields.io/badge/react-18.3.1-blue.svg" />
  </p>
</div>

---

## 📖 Overview

**PhyloC** (formerly known as Truemail) is a highly efficient, full-stack web application designed for comprehensive email intelligence. Whether you are validating a single email address or running bulk threat-detection jobs, PhyloC provides a robust dashboard, granular audit logs, and secure API key management out of the box.

Designed with simplicity and performance in mind, PhyloC features a modern React frontend and a lightweight, dependency-free Node.js backend.

## ✨ Key Features

- **🔍 Single & Bulk Lookups**: Validate single email addresses in real-time or process bulk jobs for extensive lists.
- **🛡️ Threat Detection**: Powered by an internal intelligence engine analyzing syntax, domain reputation, mailbox names, and exposure heuristics.
- **📊 Real-time Dashboard**: Monitor recent lookups, overall metrics, and user activity in an intuitive UI.
- **🔑 API Key Management**: Generate, rotate, and manage secure API keys for programmatic access.
- **📝 Audit Logging**: Every sensitive action is automatically logged to ensure complete security and transparency.
- **⚡ Lightweight Backend**: Built on native Node.js `node:http` with no external routing libraries (no Express needed).
- **💾 Zero-config Database**: Utilizes a synchronous, flat-file JSON database (`data/db.json`), making setup instantaneous.

## 🛠 Architecture & Technology Stack

### Frontend
- **Framework**: [React 18](https://react.dev/) configured with [Vite](https://vitejs.dev/)
- **Styling**: Vanilla CSS (`src/styles.css`) for maximum performance and zero dependency bloat.
- **Routing**: React Router (`react-router-dom`)
- **Data Viz**: Recharts

### Backend
- **Runtime**: [Node.js](https://nodejs.org/) (Native HTTP Server)
- **Database**: Flat-file JSON Store (`data/db.json`)
- **Security**: In-memory rate limiting, secure password hashing (`pbkdf2Sync`).

## 🚀 Getting Started

Follow these instructions to get a copy of the project up and running on your local machine for development and testing purposes.

### Prerequisites

- Node.js (v18 or higher recommended)
- npm or yarn

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/yourusername/phyloc.git
   cd phyloc
   ```

2. **Install dependencies:**
   ```bash
   npm install
   ```

3. **Start the Backend API Server:**
   ```bash
   npm run dev:server
   ```
   *The backend runs on `localhost:3000` by default. A `data/db.json` will be generated on the first run.*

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
This compiles the frontend into the `dist/` directory and serves both the app and the API simultaneously from the Node server.

## 📂 Directory Structure

```text
PhyloC/
├── data/
│   └── db.json                # JSON-based database (auto-generated)
├── public/                    # Static frontend assets
├── server/
│   ├── lib/
│   │   ├── intelligence.js    # Core email analysis engine (heuristics, scoring)
│   │   └── store.js           # Database operations, Auth, and Audit logic
│   └── index.js               # Node.js HTTP server, API routes, Rate Limiting
├── src/
│   ├── App.jsx                # Main React component, routing, and views
│   ├── main.jsx               # React entry point
│   └── styles.css             # Application styling
├── package.json               # NPM scripts and dependencies
└── vite.config.js             # Vite bundler configuration
```

## 🧠 Core Systems

### 1. Intelligence Engine (`server/lib/intelligence.js`)
The beating heart of PhyloC. It evaluates emails based on multiple risk vectors:
- **Disposable Domains**: Checks against known lists of temporary email providers.
- **Role-based Prefixes**: Flags addresses like `admin@` or `support@`.
- **Suspicious TLDs**: Penalizes domains with high abuse rates.
It calculates a composite trust score (0-100) and returns a verdict: `Safe`, `Caution`, or `High Risk`.

### 2. Custom API Router (`server/index.js`)
- Implements strict rate-limiting profiles: `public` (30/min), `auth` (10/min), and `lookup` (60/min).
- Serves API routes (`/api/auth`, `/api/lookups`, `/api/bulk-jobs`, etc.) alongside static files.

### 3. Data Store (`server/lib/store.js`)
Synchronous JSON database handling CRUD for `users`, `sessions`, `apiKeys`, `lookups`, `bulkJobs`, and `auditLogs`.

## 🧑‍💻 Developer Notes

- **Data Layer**: The system operates purely on synchronous JSON reading/writing. **Do not** introduce ORMs (Prisma, Sequelize) or SQL databases unless a major refactor is explicitly requested.
- **Security Scope**: Any new sensitive features must append events to `auditLogs`.
- **Rate Limiting**: When adding new API routes in `server/index.js`, map them to an appropriate rate-limiting profile in `selectRateProfile`.
- **Styling**: The UI relies on traditional CSS (`src/styles.css`). Do not assume utility frameworks like Tailwind or Bootstrap are available unless added.

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
