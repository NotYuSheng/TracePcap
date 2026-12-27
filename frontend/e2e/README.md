# E2E smoke tests

Playwright tests that drive the real app in a browser. They guard against
runtime-only regressions that type-checking and builds miss — notably the
React 19 issue where the old SGDS `Alert` rendered `null` and error states showed a
blank screen instead of a message (issue #384).

## Run locally

1. Bring up the stack:
   ```bash
   docker compose up -d --build
   ```
2. From `frontend/`:
   ```bash
   npm ci
   npx playwright install chromium
   npm run test:e2e
   ```

The tests target `http://localhost:8888` by default; override with
`E2E_BASE_URL`. The LLM-error tests force the `502` response via Playwright
route interception, so they do not require a (un)reachable LLM.

## What's covered

- `smoke.spec.ts` — the app loads and primary navigation renders.
- `llm-error.spec.ts` — Story and Filter Generator show a visible error alert
  (not a blank container) when generation returns `502`.

## Hero recording

`hero.spec.ts` drives the GIF at the top of the README (`sample-files/TracePcap-Hero.gif`):
~50 seconds that open on the network diagram, the most striking view, then pass quickly over
the other screens that matter. It uses `sample-files/office_showcase.pcap`
(`python3 sample-files/gen_small_office.py --showcase`: the small office plus one address two
devices held in turn, a laptop that moved address, a client nobody answered, and a telnet
login to a camera), uploaded once, kept, then reused while its name and size match (a regenerated showcase is
uploaded fresh), and the walkthrough's monitored
network (`demo-fixture.ts`, the eight weekly captures).

```bash
DEMO_SPEC=hero DEMO_WIDTH=960 DEMO_FPS=4 DEMO_COLORS=96 DEMO_START=0.4 DEMO_LOSSY=60 \
  scripts/record-demo.sh sample-files/TracePcap-Hero.gif
```

`DEMO_LOSSY=60` needs gifsicle (`sudo apt install gifsicle`); it takes the take from 12 MB to
6.4 MB with no visible damage to text.

What it shows, in order:

- **The map**, full screen (the load is fast-forwarded and `DEMO_START` skips the frame before
  full screen, since the first frame is what many sites show as the preview): the capture played
  through, a zoom onto 10.20.20.51 (the address two phones held in turn), the second phone
  opened, and the map filtered to the `unsafe protocol` flag, which leaves the telnet login framed.
- **Overview**, then **Conversations** filtered to Flagged with one opened.
- **Artifacts**: the files the capture carried, then Credentials with one cleartext login
  revealed (the showcase's FTP/NAS/scan-to-email logins), then the websites visited.
- **Story**, paged through top to bottom, then **the chat**: `HERO_QUESTION` (who logged in to
  the camera over telnet, and a Wireshark filter) answered with its tools listed under the answer.
- **MITRE ATT&CK** on `HERO_ATTACK_CAPTURE` (default `hp-sub.pcap`): the tactics, an answered one
  opened, and the attack flow. The synthetic captures tag no technique, so their page is nearly
  empty; `hp-sub.pcap` is a honeypot capture that isn't committed. Without it on the stack the
  beat falls back to the showcase's own page.
- **Monitor**: the networks, Office Audit's latest changes, then back through the captures a
  week at a time with "Earlier capture".

A drawn pointer follows the mouse, since headless video doesn't show one.

**The LLM.** Setup writes the capture's story if it has none (minutes on a local model) and
analyses the eight weekly captures if they aren't there; later takes reuse both. The chat runs
on camera, so the model must be reachable when recording; its wait (about a minute) is
fast-forwarded at 40x.

**Viewport.** The hero is filmed at 1600x900 (`HERO_SIZE` in `playwright.config.ts`) and scaled
to 960px. At 1280x720 the host drawer, up to 1040px wide, covered 80% of the frame and read as a
zoomed-in view; text is still legible after the scale-down.

**Pace.** Keep it snappy: about a second on a screen, a second and a half at most, and a fast
pointer. A viewer scrolling a README gives the GIF a few seconds.

**Size.** GitHub won't render a README image over 10MB; these settings give ~9.8MB, with no room
left. The motion is the cost (the map's playback, the story's scroll, the Monitor map redrawn for
each week), around 0.25MB a second against almost nothing for a page that holds still. 4fps is
what fits; 5fps at 960px is ~11MB, and below 960px the text blurs. The lossy pass
(`DEMO_LOSSY`) saved little on this clip. Check the printed size after any change.

## Demo recording

`demo.spec.ts` is not a test — it drives the walkthrough recorded for the README
GIF (`sample-files/TracePcap-Demo.gif`). It follows the **Office Audit scenario**
from `docs/sample-files.rst`: eight weekly captures of an office network, where
policy violations escalate and then subside after an audit notice.

It is **opt-in**: the `demo` project only registers when `DEMO=1`, so a normal
`npm run test:e2e` doesn't record video or wait out its pacing.

### Record against an empty stack

The demo seeds its own data (uploads the eight `sample-files/monitor_large/`
captures, creates the network, adds snapshots) and expects nothing else to be
there. Record against a fresh stack:

```bash
docker compose down -v        # ⚠️ destroys all uploaded pcaps and monitor data
docker compose up -d
scripts/record-demo.sh        # records, then encodes over the README GIF
```

This isn't fussiness. Node roles are keyed by **`file_id`, not `network_id`**
(`node_roles` has no network column), so any network sharing a capture sees and
writes the same role labels. A stack with existing data will show *its* labels in
the GIF, and the recording will write labels back into files other networks use.
An empty stack is the only way the recording is both reproducible and
non-destructive.

The first run analyses all eight captures (a few minutes). Later runs reuse them.

Record without encoding (writes a WebM under `test-results/`):

```bash
npm run demo:record
```

The spec deletes any existing copy of the fixture first, so each run records a
genuine first upload rather than the dedup ("Open existing") path.

Tuning knobs on `record-demo.sh`: `DEMO_WIDTH` (default 640), `DEMO_FPS` (6),
`DEMO_COLORS` (128), and `DEMO_START` (seconds to skip at the start, default 0).
`DEMO_SPEC=hero` records the hero instead of this walkthrough.
Pacing lives in the `BEAT`/`READ` constants in the spec, and it dominates size:
the GIF costs ~100KB per second of runtime, so trimming holds beats tuning the
encoder. Raising width/fps/colors grows the file fast — check the printed size.

When the UI changes, the spec's selectors are what break — tab labels are
matched by visible text, so renaming a tab fails the recording loudly rather
than silently omitting it.
