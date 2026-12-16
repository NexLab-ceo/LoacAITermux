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
