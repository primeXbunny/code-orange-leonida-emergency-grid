# CODE ORANGE: LEONIDA EMERGENCY GRID

**Category:** Web Exploitation
**Difficulty:** Hard
**Points:** 700
**Flag format:** `ARC{...}`

## Story

Hurricane Annette is bearing down on Leonida. The state's public safety
grid — the **Leonida Emergency Alert Network (LEAN)** — is the only thing
standing between the coastline and chaos: bulletins, radar, storm reports,
all running through one dashboard.

Except the grid itself is quietly broken. Somewhere behind the public
dashboard sits an internal node that was never meant to answer to anyone
outside the network — and tonight, with the storm bearing down and half the
response teams scrambling, nobody's watching it closely enough.

You've been brought in before landfall to find the gap in the grid and pull
what's locked behind it, before the wrong people do.

## Objective

Investigate the LEAN website, find the path from the public dashboard into
the parts of the grid that were never supposed to be reachable, and recover
whatever is waiting on the other side.

## Difficulty Notes

This is a **hard** challenge. It is not one bug — it's a chain. Each stage
on its own is a known class of web vulnerability; solving it requires
finding all of them, in the right order, and making them talk to each
other. A single request will not get you the flag. Read everything the site
gives you before you start firing payloads.

## Submission

Submit the flag exactly as recovered, in the format `ARC{...}`.

See `hints.md` if you get stuck.
