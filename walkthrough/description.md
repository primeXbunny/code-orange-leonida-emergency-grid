# Walkthrough Folder — CODE ORANGE: Leonida Emergency Grid

> ⚠️ **Organizer-only.** Everything in this folder spoils the challenge,
> including the working exploit and the flag. Never share this folder, or
> anything in it, with players. Players only ever get `challenge/`
> (optionally just `challenge/description.md` and `challenge/hints.md`).

## What's in here

| File | What it is |
|---|---|
| `WALKTHROUGH.md` | The full, creative, step-by-step solve — written as an investigation narrative. Covers reconnaissance, discovering the radar feed fetcher, the SSRF filter and its bypass, finding the internal alert-sync node, the insecure deserialization endpoint, hosting a payload via the storm-report upload, and chaining all four into the flag. |
| `WALKTHROUGH.pdf` | The same walkthrough, laid out as a styled, hurricane/emergency-grid-themed PDF. |
| `solve.py` | A reference exploit script that performs the full chain end to end against a live deployment (`python solve.py http://localhost:5000`). |

## Why this exists

- **Verification** before an event: confirm the deployed challenge is
  solvable exactly as intended, end to end, after every rebuild.
- **Judging / scoring support**: check a participant's writeup against the
  intended path.
- **Onboarding co-organizers** without making them re-derive the exploit
  chain themselves.

## Keeping it safe

- This folder should stay out of anything handed to players.
- The flag shown here is only correct for the specific `CTF_FLAG` value set
  in `challenge/.env` at build time — if you change the flag before an
  event, regenerate the PDF so it doesn't show a stale value.
