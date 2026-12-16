# Qwen Home

Family web interface for a local Qwen2.5-Coder-3B model running on Android/Termux.

## Current MVP
- Separate owner/member accounts and private chat histories.
- Owner can create family accounts.
- Chat UI and OpenAI-compatible local model endpoint.
- Responsive browser interface.
- Authenticated web-search API via Brave Search (optional BRAVE_SEARCH_API_KEY).

## Requirements
- Go 1.23+
- A local Qwen runtime exposing an OpenAI-compatible `/v1/chat/completions` endpoint.

## Termux setup
```bash
pkg update
pkg install golang git
git clone https://github.com/NexLab-ceo/LoacAITermux.git
cd LoacAITermux
cp .env.example .env
```

Edit `.env`: set a random `QWEN_HOME_SECRET` (32+ characters), an owner password (12+ characters), and the local model API URL. Load variables with `set -a; source .env; set +a`.

Run:
```bash
go mod tidy
go run ./cmd/qwen-home
```

Open `http://PHONE-LAN-IP:8787` from a device on the same trusted Wi-Fi. Set `COOKIE_SECURE=true` only behind HTTPS.

## Available integrations
- Web search endpoint: `GET /api/search?q=...`; in chat, send `/search your query` to pass results into Qwen. Requires `BRAVE_SEARCH_API_KEY`.
- Owner-only GitHub OAuth, encrypted token storage, repository listing and browsing.
- Serialized inference queue that gives Owner requests priority over waiting family requests.

Chat rename/delete and production hardening are still pending. Do not expose this MVP directly to the public internet.


## GitHub OAuth (Owner only)

Create a GitHub OAuth App and set its callback URL to `https://YOUR_HOST/api/github/callback`. Configure `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, and `GITHUB_CALLBACK_URL` in the server environment. The Owner connects GitHub from the sidebar. The access token is encrypted at rest using `QWEN_HOME_SECRET`. Only the Owner can start OAuth, view connection status, list repositories, and browse repository contents.

## Owner priority

Model inference requests are serialized. When requests are waiting, Owner requests are selected before family-member requests.
