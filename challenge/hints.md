# Player Hints — CODE ORANGE: Leonida Emergency Grid

Hints are listed in order of increasing specificity. Use only as many as you need.

## Hint 1 (Reconnaissance)
Walk every page before touching anything: Overview, Bulletins, Radar, Storm
Reports, Grid Diagnostics. This challenge rewards reading more than
guessing. One of those pages is an internal engineering log — read it like
an incident report, not decoration.

## Hint 2 (The radar feed)
The Radar page lets you load an external overlay feed by URL. Think about
what a feature like that actually does on the server: it has to fetch
*something*, from *somewhere you specify*. What happens if you point it
somewhere that isn't a public radar provider?

## Hint 3 (The filter)
The feed fetcher blocks requests containing the literal text
`127.0.0.1`, `localhost`, and a couple of other obvious strings. A
blocklist on literal strings is not the same thing as a blocklist on
*addresses*. IPv4 addresses have more than one way to be written.

## Hint 4 (What's actually behind the filter)
The diagnostics log mentions a second node on the grid — one that's never
published outside the network, reachable only from inside. If your feed
fetcher can reach *any* internal address, it can reach that node too.

## Hint 5 (What that node does)
That internal node has a "template restore" feature: give it a URL, and it
fetches whatever's there and loads it as a template bundle directly, no
questions asked about what format the bundle is actually in. What Python
format "deserializes" effectively anything you hand it, including code to
run?

## Hint 6 (Getting your payload in reach)
The internal node can only fetch things that are reachable from inside the
grid's own network. You need to host your payload somewhere inside that
same network before you can point the internal node at it. Is there a
feature on the public site that stores a file for you and hands you back a
URL?

## Hint 7 (Putting it together)
The full chain is: host a payload publicly &rarr; make the radar feed
fetcher reach the internal node (via an address format its filter doesn't
recognize) &rarr; have the internal node's restore feature fetch your
hosted payload (through that same kind of address) and load it. What comes
back from that chain is your flag.
