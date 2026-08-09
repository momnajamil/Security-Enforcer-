# Security Enforcer
**Your browser's active security companion.** A privacy-first Google Chrome extension (Manifest V3) that turns Chrome's passive warnings into real-time, educational protection — with zero external servers and zero data leaving your device.

![Manifest](https://img.shields.io/badge/manifest-v3-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Chrome%20%7C%20Edge-orange)
![Status](https://img.shields.io/badge/status-active-brightgreen)

---

## Overview
Security Enforcer is a lightweight Chrome extension that runs continuously in the background to assess, detect, and explain potential security risks while you browse. It consolidates three cyber-hygiene essentials — **password strength analysis**, **malicious link detection**, and **browser permission monitoring** — into a single, unified extension.

Everything runs **100% locally**. No API calls, no telemetry, no external servers — all analysis and storage happen inside Chrome's sandboxed extension environment using `chrome.storage.local`.

Built as a final year project (SRS baselined) by:
| Momna Jamil | 2023336 |

## Features
### Real-Time Password Strength Evaluation
- Monitors every password field on every page as you type
- Local entropy approximation, common-password checks, and pattern detection (sequences, repeats, keyboard walks, dates)
- Color-coded strength meter, 0–100 score, and plain-language improvement tips — all within **100ms** of each keystroke
- Passwords are **never** transmitted anywhere

### Malicious Link & Phishing Detection
- Rule-based, on-device URL analysis: HTTPS enforcement, domain reputation, suspicious keywords, IP-address URLs, link shorteners
- Classifies every URL as `safe` / `low` / `medium` / `high` risk with logged reasons
- 1-hour result caching to keep browsing fast; no external threat-intel API calls

### Permission Monitoring
- Intercepts and logs access requests for **camera, microphone, geolocation, notifications, and clipboard**
- Tracks live permission state via the Permissions API
- Full per-site history, grouped and viewable in the dashboard

### Security Dashboard
- Real-time overall security score (letter grade A+ → D)
- Password strength breakdown, recent threats, permission audit trail, and daily/weekly trend charts
- Auto-refreshes every 5 seconds and instantly on any `storage.onChanged` event

### One-Click Security Reports
- Generates a human-readable `.txt` report (threats, weak passwords, permission log, trends, recommendations) in under 5 seconds
- JSON data export for backup/analysis

### Popup Quick View
- 350px popup with live stats: threats blocked, security score, weak passwords, active permissions
- One-click "Scan Current Page" and "Open Full Dashboard" actions

### Built-In Education
- Every alert — password, threat, or permission — ships with a plain-language explanation, not just a red flag

---

## Tech Stack
- **Platform:** Chrome Extension — Manifest V3
- **Languages:** JavaScript (ES6+), HTML5, CSS3
- **Storage:** `chrome.storage.local` (batched writes via a Storage Manager)
- **APIs used:** `chrome.tabs`, `chrome.runtime`, `chrome.notifications`, `chrome.webNavigation`, `chrome.storage`, `navigator.permissions`
- **No frameworks, no build step, no external dependencies for core logic**

---

## Architecture

```
                     Chrome Runtime Messaging (chrome.runtime.sendMessage)
┌──────────────────┐        ┌────────────────────────┐        ┌──────────────────┐
│  Content Scripts  │──────▶│  Background Service      │──────▶│   Chrome Storage   │
│  content.js        │        │  Worker (background.js) │        │  (chrome.storage.  │
│  permissionMonitor  │◀──────│  • LinkDetector          │◀──────│   local)           │
│  Content.js         │        │  • PermissionMonitor     │        └──────────────────┘
└──────────────────┘        │  • StorageManager        │                 ▲
        │  monitors DOM /     └────────────────────────┘                 │
        │  intercepts APIs             │  notifications                 │ read/write
        ▼                              ▼                                 │
┌──────────────────┐        ┌────────────────────────┐        ┌──────────────────┐
│    Web Pages       │        │   Browser Notifications  │        │  Popup / Dashboard │
│  (password fields,  │        │  (high/medium risk)      │        │  popup.html/js      │
│   permission APIs)  │        └────────────────────────┘        │  dashboard.html/js  │
└──────────────────┘                                             └──────────────────┘
```

Full 4+1 architectural views (use case, logical, development, process, physical), class diagram, sequence diagrams, and UI mockups are documented in the [SRS](docs/Security_Enforcer_Final_SRS_Document.pdf).

### Project Structure
```
security-enforcer/
├── manifest.json                    # Manifest V3 config
├── background.js                    # Service worker — core logic, message hub
├── content.js                       # Injected: password field monitoring
├── permissionMonitorContent.js      # Injected: permission API interception
├── popup/
│   ├── popup.html
│   ├── popup.css
│   └── popup.js
├── dashboard/
│   ├── dashboard.html
│   ├── dashboard.css
│   └── dashboard.js
├── assets/
│   ├── icons/                       # Extension icons (16/48/128)
│   ├── img/ fonts/ css/ scss/ js/   # Argon Dashboard UI theme assets
├── docs/
│   └── Security_Enforcer_Final_SRS_Document.pdf
├── LICENSE
└── README.md
```

---

## Installation

### From source (Developer Mode)
1. Clone the repository
   ```bash
   git clone https://github.com/<your-username>/security-enforcer.git
   cd security-enforcer
   ```
2. Open Chrome (or Edge) and navigate to `chrome://extensions`
3. Enable **Developer mode** (top-right toggle)
4. Click **Load unpacked** and select the cloned project folder
5. Pin the extension from the toolbar and click the icon to open the popup

> Requires Google Chrome or Microsoft Edge (desktop) on Windows, macOS, or Linux.

---

## Usage
- **Passwords:** Just type into any password field — a strength widget appears automatically below it.
- **Links:** Browsing is monitored automatically; risky pages trigger a notification and are logged.
- **Manual scan:** Click the extension icon → **Scan Current Page**.
- **Dashboard:** Click the extension icon → **Open Full Dashboard** for the complete security overview.
- **Reports:** From the dashboard, click **Generate Report** to download a `.txt` summary, or **Export Data** for raw JSON.
- **Reset:** **Clear Data** in the dashboard wipes all stored history (irreversible, confirmation required).

---

## Privacy
Security Enforcer is built privacy-first:
- All password, URL, and permission analysis runs **locally** in the browser
- **Zero** network requests to external servers for any analysis
- No passwords, browsing history, or personal data are ever collected or transmitted
- All data stays inside Chrome's sandboxed storage on the user's own device

---

## Performance Targets
| Metric | Target |
|---|---|
| Password analysis | ≤ 100 ms per keystroke |
| Permission event → dashboard | ≤ 300 ms |
| Dashboard load | ≤ 1 second |
| Report generation | ≤ 5 seconds |
| Peak RAM usage | ≤ 200 MB |
| Background CPU usage | ≤ 10% |

---

## Roadmap
- [ ] Firefox / Manifest V3-compatible cross-browser support
- [ ] Configurable scan sensitivity and whitelist management
- [ ] Scheduled (daily/weekly) automatic report generation
- [ ] Dark mode for popup and dashboard
- [ ] Localization / multi-language support

---

## Documentation
The complete **Software Requirements Specification (SRS)** — including product scope, functional & non-functional requirements, use cases, UML diagrams (use case, class, sequence, communication, package, activity, deployment), and UI design specs — is included in [`docs/Security_Enforcer_Final_SRS_Document.pdf`](docs/Security_Enforcer_Final_SRS_Document.pdf).

---

## Contributing
Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on reporting issues, proposing features, and submitting pull requests.

---

## Acknowledgements

- Dashboard UI built on the [Argon Dashboard](https://www.creative-tim.com/product/argon-dashboard) design system
- Research referenced from Reeder et al. (password strength meters), Egelman et al. (browser phishing warnings), and the OWASP Top Ten
