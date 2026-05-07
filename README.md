Yes — based on your actual files, use this **reliable README.md**:

````markdown
# Babu Rao AI Detector

A privacy-focused AI spam, phishing, and scam message checker for emails, SMS, and chat messages. Users can paste text, upload message files, or use voice input to get a spam probability score, threat level, suspicious signals, and safety suggestions.

Live Website: https://baburaoaidetector.netlify.app/

## Features

- Spam, phishing, scam, and malicious message detection
- Real-time message scanning
- Local heuristic fallback model
- Optional OpenAI Responses API backend analysis
- Risk score with Low, Medium, and High threat levels
- Suspicious phrase highlighting
- Smart safety suggestions
- File upload support for TXT, EML, CSV, JSON, HTML, and HTM
- Browser voice input support
- Local scan history using browser localStorage
- PDF-ready report export
- Responsive modern UI

## Tech Stack

- HTML
- CSS
- JavaScript
- Python
- Node.js local static server
- Optional OpenAI Responses API

## Project Structure

```text
.
├── __pycache__/
├── aapp.py
├── app.js
├── app.py
├── index.html
├── README.md
├── serve-local.js
└── styles.css
````

## File Overview

* `index.html` contains the main website UI, SEO metadata, scanner layout, privacy section, history section, FAQ, and report area.
* `styles.css` contains the complete responsive design, theme colors, dashboard styling, radar panel, forms, buttons, and animations.
* `app.js` controls frontend scanning, local risk analysis, file upload, voice input, scan history, suspicious phrase detection, logs, and report export.
* `app.py` runs the Python backend server, `/api/analyze` endpoint, rate limiting, sanitization, local fallback detection, and optional OpenAI analysis.
* `aapp.py` is a small Python entry point that imports and runs `main()` from `app.py`.
* `serve-local.js` is a simple Node.js static server for frontend-only local preview.

## Getting Started

### Run with Python backend

```bash
python app.py
```

Then open:

```text
http://127.0.0.1:5000/
```

The app works without an API key by using the built-in fallback spam/phishing model.

## Optional OpenAI Setup

To enable deeper AI-powered analysis, set your OpenAI API key.

### Windows PowerShell

```powershell
$env:OPENAI_API_KEY="your_api_key_here"
python app.py
```

### macOS / Linux

```bash
export OPENAI_API_KEY="your_api_key_here"
python app.py
```

Optional model override:

```bash
OPENAI_MODEL="gpt-5.4-mini" python app.py
```

## Environment Variables

| Variable         | Default        | Description                             |
| ---------------- | -------------- | --------------------------------------- |
| `HOST`           | `127.0.0.1`    | Backend server host                     |
| `PORT`           | `5000`         | Backend server port                     |
| `OPENAI_API_KEY` | Empty          | Enables OpenAI-backed analysis          |
| `OPENAI_MODEL`   | `gpt-5.4-mini` | Model used for optional OpenAI analysis |

## API Endpoint

### Analyze Message

```http
POST /api/analyze
Content-Type: application/json
```

Request:

```json
{
  "text": "Your suspicious message here"
}
```

Example response:

```json
{
  "probability": 88,
  "level": "high",
  "verdict": "Spam likely",
  "hits": [
    "Credential or OTP request",
    "Urgency or fear pressure"
  ],
  "suggestions": [
    "Treat this as unsafe: do not click links, open files, or reply."
  ],
  "source": "Python calibrated fallback model",
  "timestamp": "2026-05-07T10:00:00Z",
  "excerpt": "Your suspicious message here"
}
```

## Frontend-Only Preview

You can preview the static frontend using Node.js:

```bash
node serve-local.js
```

Then open:

```text
http://127.0.0.1:4173/
```

Note: for full backend analysis, use:

```bash
python app.py
```

## Security and Privacy

* Scan history is saved locally in the browser.
* Sensitive-looking OTPs, passwords, PINs, and card-like numbers are redacted from saved excerpts.
* API keys are handled only by the Python backend.
* The backend sanitizes input and limits request size.
* Do not upload highly sensitive banking, password, OTP, or identity documents.

## Deployment

This project can be deployed as a static frontend on Netlify.
For backend API functionality, deploy the Python backend separately or use a platform that supports Python servers.

## Author

Made by Aayush sahu with love 


