# Notice

This repository contains a wireless frame generator. Running it will disconnect
clients from nearby Wi-Fi networks for as long as it is active.

Deauthentication and disassociation are ordinary 802.11 management frames in the
unlicensed 2.4 GHz ISM band. No licence is required to transmit them and no
hardware modification is involved. Nothing here is unique to this project; the
contribution is the detector and the measurement method, not the attack.

Operational notes:

- Both nodes must share a channel. The attack node is 2.4 GHz only.
- A deauth flood is a denial of service, not damage. Clients reconnect on their own.
- Running it at a venue without warning the operator is antisocial but harmless.
- Frames are hand-built, so 802.11w/PMF-capable clients behave differently from
  legacy ones. Only legacy behaviour is in scope.

See `docs/ethics.md` for the longer version.