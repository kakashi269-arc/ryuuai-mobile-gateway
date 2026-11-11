# RyuuAI mobile gateway

Deploy this directory as a **private** repository to Render. Provider keys belong in Render's Environment page and must never be committed to GitHub or included in the Android APK.

## Render settings

- Runtime: Python 3
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 4 app:app`
- Health check: `/health`

Set these Render environment variables:

- `GROQ_API_KEY`
- `ELEVENLABS_API_KEY` (optional if voice cloud generation is desired)
- `ELEVENLABS_VOICE_ID` (optional if voice cloud generation is desired)
- `FISH_AUDIO_API_KEY` (optional automatic fallback when ElevenLabs is unavailable)
- `FISH_AUDIO_VOICE_ID` (the Fish Audio reference ID for Ryuu's fallback voice)
- `RYUU_PAIRING_SECRET` (a private code used once on a new phone)
- `RYUU_TOKEN_SECRET` (long random secret used to sign device tokens)

`GROQ_MODEL` defaults to `openai/gpt-oss-120b`.

## Privacy model

- The gateway does not log chat text, contact names, voice text, provider keys, or pairing codes.
- Android pairs once with `POST /v1/pair` and receives a signed token valid for 30 days.
- `/v1/chat` and `/v1/voice` require that token and are rate-limited per paired device.
- HTTPS is supplied by Render's public `onrender.com` address.
