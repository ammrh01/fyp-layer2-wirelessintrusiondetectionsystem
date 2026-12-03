# Ethics and legal position

## Regulatory

2.4 GHz operation falls under the unlicensed ISM allocations (MCMC Class
Assignment in Malaysia, FCC Part 15.247 in the US, ETSI EN 300 328 in the EU).
The ESP32 module is type-approved for that band. The firmware emits valid
management frames at compliant power, so no licence or notification applies.

## What the tool does to third parties

Deauthentication is unauthenticated by design. Any client that receives the frame
drops its association. There is no negotiation and no state to corrupt, so the
effect is bounded: clients re-associate within seconds.

Two practical consequences:

- Range is limited to the AP's coverage. The tool is not a jammer.
- Clients with PMF (802.11w) still disconnect but re-key quickly, so floods appear
  weaker against them. Out of scope for this project.

## Responsible use in practice

1. Prefer the lab AP. Fall back to a public AP only outside peak hours.
2. Announce before flooding a shared channel; a 500-frame burst is visible.
3. Keep pps under 200 unless the trial requires otherwise.
4. Log the channel and pps of every run so results are reproducible.

## Data handling

The sentry captures MAC addresses, which are pseudonymous but persistent. Trial
captures in `data/trials/` are kept out of version control for that reason. No
payloads are stored, only management headers.

## Consent

No human subjects are involved; the unit of study is the frame stream, not the
user. Local MAC randomisation means captured addresses are already unstable on
modern handsets.