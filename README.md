# CODE ORANGE: LEONIDA EMERGENCY GRID

A hard-difficulty Web Exploitation CTF challenge — a chained **SSRF filter
bypass into an internal-only service, escalated via insecure Python
deserialization** — set in a fictional hurricane emergency-alert network,
in the same Leonida/Vice-City-inspired world as GTA VI.

- **Category:** Web Exploitation
- **Difficulty:** Hard
- **Points:** 700
- **Flag format:** `ARC{...}`
- **Stack:** Python, Flask, requests, HTML/CSS/JS, Docker

## Project structure

```
challenge/            Organizer-hosted deployment. Players never see this
                       folder — they only reach the running website.
  Dockerfile
  docker-compose.yml
  .dockerignore
  .env.example         Template for the real .env (copy it, see below)
  requirements.txt
  app.py               Public-facing Flask app (the vulnerable radar/report
                       routes, port 5000)
  internal_service.py  Internal-only "alert-sync" Flask app (the insecure
                       deserialization endpoint, bound to 127.0.0.1:8500,
                       never published by docker-compose)
  templates/           Jinja2 HTML templates
  static/              Hurricane/emergency-grid-styled CSS
  description.md       Story/objective brief (share this with players)
  hints.md             Hints, in increasing order of detail (optional to share)

walkthrough/          Organizer-only — do NOT hand this to players
  description.md       What's in this folder and why
  WALKTHROUGH.md       Full, creative, step-by-step solve guide
  WALKTHROUGH.pdf      The same walkthrough as a styled PDF
  solve.py             Reference exploit script

tests/                Automated pytest suite that boots both services for
                       real and drives the full exploit chain end to end
README.md             This file
```

## The vulnerability chain

1. **SSRF filter bypass.** The public `/radar/fetch?url=` endpoint proxies a
   request to whatever URL it's given, so a "load external radar overlay"
   feature can show third-party storm data. It blocks the literal strings
   `127.0.0.1`, `localhost`, `0.0.0.0`, `::1` — but not alternate IPv4
   encodings (decimal, octal, short-form) that the OS resolver still treats
   as loopback. `http://2130706433:8500/...` reaches `127.0.0.1:8500`
   without ever containing a blocked substring.
2. **Reaching the internal node.** Port 8500 runs a second Flask app
   (`internal_service.py`) that is bound to `127.0.0.1` only and never
   published in `docker-compose.yml` — it's unreachable from outside the
   container by design, reachable only through the SSRF bypass above.
3. **Insecure deserialization.** That internal node's `/internal/restore`
   endpoint fetches a URL and runs `pickle.loads()` on whatever bytes come
   back, no validation at all. Pointing it (through the same SSRF bypass)
   at an attacker-hosted pickle payload gets arbitrary code execution.
4. **Hosting the payload.** The public `/report` storm-report upload stores
   whatever file is submitted verbatim and serves it back byte-for-byte at
   `/uploads/<name>` — a built-in way to host a malicious pickle payload
   somewhere reachable from inside the grid's own network.

Chaining all four recovers `challenge/flag.txt`'s contents via the pickle
payload's command execution.

## How the flag is handled

Same model as other challenges in this series: players never receive the
Dockerfile, source, or any challenge file — the organizer builds and hosts
one container, and every player attacks the same live site over the
network. The flag is kept out of the repository entirely:

1. It lives in `challenge/.env` (gitignored — never commit this), which you
   create locally from `challenge/.env.example`.
2. It's baked into the built image at `challenge/flag.txt` via a Docker
   build arg — there is no flag file in the source tree itself.

## Deploying the challenge (organizer)

```bash
cd challenge
cp .env.example .env
# edit .env and set CTF_FLAG to the real flag
docker compose up --build -d
```

The site is then available at:

```
http://localhost:5000
```

To stop it:

```bash
docker compose down
```

## Security notes for organizers

- The container runs as a non-root user (`gridops`), exposes only port
  5000, and has no access to the host filesystem, Docker socket, or
  privileged capabilities.
- Port 8500 (the internal node) is never published — it's only reachable
  from inside the container's own network namespace, which is exactly what
  the SSRF stage of the challenge exploits.
- `challenge/.env` is gitignored — double-check `git status` before pushing
  to make sure it was never staged.
- **Do not export or share the built image or container.** The flag is
  passed as a Docker build arg, visible via `docker history --no-trunc`
  against the image. Fine for "you build and host it, players only reach it
  over HTTP" — not safe if the image itself is ever handed out.
- Rebuild from a clean state before an event (`docker compose down && docker
  compose up --build -d`, from inside `challenge/`) to confirm there's no
  leftover state (uploaded files, etc.) between runs.

## Running the automated tests

The test suite boots both Flask services for real (on loopback ports) and
drives the full exploit chain with actual HTTP requests — this bug can't be
exercised with an in-process test client alone, since the internal node
calls back out to the public node mid-request.

```bash
pip install -r challenge/requirements.txt pytest requests
CTF_FLAG='ARC{code_orange_grid_breach_b504e766c4c0b1f5}' python -m pytest tests/
```

## Verifying the solve path against a running container

```bash
cd challenge
cp .env.example .env   # set the real CTF_FLAG first
docker compose up --build -d
cd ..
pip install requests
python walkthrough/solve.py http://localhost:5000
```

This should print the flag you set in `challenge/.env`.
