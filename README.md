# Qwen Home

A private, family-accessible web interface for a local Qwen2.5-Coder-3B model running on Android/Termux.

## Goals
- Separate accounts and private chat histories.
- Owner account has the highest priority and manages family accounts.
- GitHub integration is available to the owner only.
- Web search is available to all signed-in users.
- Responsive ChatGPT-style interface.

## Architecture
- FastAPI backend hosted on the Android device in Termux.
- Local model accessed through an OpenAI-compatible API endpoint.
- SQLite for accounts, sessions, and chat history.
- GitHub OAuth credentials and tokens stay on the server and are never exposed to family accounts.

## Development status
Initial project scaffold. The model endpoint and Termux launch command must be configured for the specific local Qwen runtime before chat requests can work.

## Planned configuration
Copy `.env.example` to `.env` and set a strong secret, the owner bootstrap password, and the local model API URL.

Never expose this server directly to the public internet without HTTPS, secure authentication, and a private network/VPN or equivalent access control.

## Run in Termux (initial MVP)

```bash
pkg update
pkg install python git
git clone https://github.com/NexLab-ceo/LoacAITermux.git
cd LoacAITermux
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env`: set `QWEN_HOME_SECRET` to a random string of 32+ characters and set a unique owner password of 12+ characters. Set `QWEN_API_BASE_URL` to the OpenAI-compatible URL exposed by your local Qwen runtime.

Start the web app:

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8787
```

Open `http://PHONE-LAN-IP:8787` from a device on the same trusted Wi-Fi network. For this initial local-network setup, `COOKIE_SECURE=false` is suitable; set it to `true` when serving behind HTTPS.

## Not implemented yet

Web search, GitHub OAuth/repository access, account deletion/management, owner-priority request scheduling, chat rename/delete, and production-grade deployment hardening are planned next. Do not expose the initial MVP directly to the public internet.
