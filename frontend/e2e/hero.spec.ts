import { test, expect, Page, Locator, APIRequestContext } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Timeline } from './demo-timeline';
import { NETWORK_NAME, seedWeekFiles, seedNetwork } from './demo-fixture';

/**
 * The README's hero GIF. It opens on the network diagram, the most striking thing TracePcap
 * shows: the map full screen and the capture played through, then a zoom onto one address that two
 * devices held in turn, one of them opened, and the map filtered down to the flagged flow (a
 * telnet login to a camera). Then a quick pass over the other screens that matter: the Overview,
 * the flagged conversations with one open, the Artifacts (files, a cleartext login revealed, the
 * websites visited), the story paged through and a question to the chat
 * (its tools listed under the answer), the MITRE ATT&CK page, and a network watched over eight
 * weekly captures, stepped back a week at a time. Snappy on purpose: about a second on a screen.
 * The story is written before the recording starts (setup, not story); the chat's wait is
 * fast-forwarded.
 *
 * The capture is `office_showcase.pcap` (`python3 sample-files/gen_small_office.py --showcase`),
 * the small office plus the things the map is best at showing; the monitored network is the
 * walkthrough's eight weekly captures (`demo-fixture.ts`). The ATT&CK beat uses
 * `HERO_ATTACK_CAPTURE` (default `hp-sub.pcap`, a honeypot capture that isn't committed) when the
 * stack has it, since the synthetic captures tag no technique; otherwise the showcase's own page.
 * Recorded with
 * `DEMO_SPEC=hero scripts/record-demo.sh sample-files/TracePcap-Hero.gif`.
 */

const here = path.dirname(fileURLToPath(import.meta.url));
const CAPTURE = 'office_showcase.pcap';
const CAPTURE_PATH = path.resolve(here, '../../sample-files', CAPTURE);

const timeline = new Timeline();

/**
 * The capture, uploaded once (kept, not expired) and reused after that. Reused only when the name
 * and the size both match the committed file: regenerating the showcase changes its size, and a
 * name-only match would film the stale upload (one from before #1538 had no logins to show).
 */
async function ensureCapture(request: APIRequestContext): Promise<string> {
  const size = fs.statSync(CAPTURE_PATH).size;
  const list = await request.get('/api/v1/files?page=1&pageSize=200');
  const existing = ((await list.json()).data ?? []).find(
    (f: { fileName: string; fileSize: number; status: string }) =>
      f.fileName === CAPTURE && f.fileSize === size && f.status === 'completed'
  );
  if (existing) return existing.fileId;
  const up = await request.post('/api/v1/files', {
    multipart: {
      file: {
        name: CAPTURE,
        mimeType: 'application/octet-stream',
        buffer: fs.readFileSync(CAPTURE_PATH),
      },
      enableNdpi: 'true',
      enableSuricata: 'false',
      enableFileExtraction: 'true',
      expires: 'false',
    },
    timeout: 120_000,
  });
  expect(up.ok() || up.status() === 409, `upload failed: ${up.status()}`).toBeTruthy();
  const body = await up.json();
  const fileId: string = body.fileId ?? body.existingFileId;
  await expect
    .poll(async () => (await (await request.get(`/api/v1/files/${fileId}`)).json()).status, {
      timeout: 180_000,
    })
    .toBe('completed');
  return fileId;
}

/** The capture's story, written now (minutes on a local model) unless it already has one. */
async function ensureStory(request: APIRequestContext, fileId: string) {
  const have = await request.get(`/api/v1/stories?fileId=${fileId}`);
  if (have.status() === 200) return;
  const job = await request.post(`/api/v1/files/${fileId}/story-jobs`, { data: {} });
  expect(job.ok(), `story job failed to start: ${job.status()}`).toBeTruthy();
  const jobId: string = (await job.json()).id;
  await expect
    .poll(async () => (await (await request.get(`/api/v1/ai-jobs/${jobId}`)).json()).status, {
      timeout: 15 * 60_000,
      intervals: [5_000],
    })
    .toBe('DONE');
}

/** The analysis rail's sections, by the start of their accessible names (a badge may follow). */
async function openSection(page: Page, name: RegExp) {
  await page.evaluate(() => window.scrollTo(0, 0));
  await showClick(page, page.locator('nav.analysis-rail').getByRole('button', { name }).first());
  await page.waitForTimeout(120);
  await page.evaluate(() => window.scrollTo(0, 0));
}

/** Page through the whole document quickly: a short scroll, a glance, the next. */
async function scrollThrough(page: Page) {
  const step = await page.evaluate(() => Math.round(window.innerHeight * 0.95));
  for (let i = 0; i < 20; i++) {
    const atEnd = await page.evaluate(
      () => window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 4
    );
    if (atEnd) break;
    for (let k = 0; k < 3; k++) {
      await page.mouse.wheel(0, step / 3);
      await page.waitForTimeout(40);
    }
    await page.waitForTimeout(300);
  }
}

/** Bring a card to the top of the page, below the sticky header, as an in-page link does. */
async function showComponent(target: Locator) {
  await target.evaluate(el =>
    (el.closest('[data-slot="card"], .ov-card, section') ?? el).scrollIntoView({ block: 'start' })
  );
  await target.page().waitForTimeout(120);
}

/**
 * A visible pointer: headless video doesn't draw the mouse, so clicks would happen with nothing on
 * screen moving to them.
 */
async function showPointer(page: Page) {
  await page.addInitScript(() => {
    window.addEventListener('DOMContentLoaded', () => {
      const dot = document.createElement('div');
      dot.style.cssText =
        'position:fixed;left:-40px;top:-40px;width:28px;height:28px;margin:-14px 0 0 -14px;border-radius:50%;' +
        'background:rgba(89,37,220,.25);border:2px solid #5925dc;pointer-events:none;z-index:2147483647;' +
        'transition:transform .12s ease-out';
      document.body.appendChild(dot);
      document.addEventListener(
        'mousemove',
        e => {
          dot.style.left = `${e.clientX}px`;
          dot.style.top = `${e.clientY}px`;
        },
        true
      );
      document.addEventListener('mousedown', () => (dot.style.transform = 'scale(.7)'), true);
      document.addEventListener('mouseup', () => (dot.style.transform = ''), true);
    });
  });
}

/** Move to the element in steps (a teleport reads as a jump cut), then click. */
async function showClick(page: Page, target: Locator) {
  await target.scrollIntoViewIfNeeded({ timeout: 10_000 });
  const box = await target.boundingBox({ timeout: 10_000 });
  if (box) {
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 8 });
    await page.waitForTimeout(90);
  }
  await target.click({ timeout: 10_000 });
}

/** Where a node is on screen, by its label (the last one, when two share it). */
async function nodeOnScreen(page: Page, label: string) {
  return page.evaluate(l => {
    type S = {
      getContainer(): HTMLElement;
      getGraph(): { forEachNode(cb: (n: string, a: { label?: string }) => void): void };
      getNodeDisplayData(n: string): { x: number; y: number } | null;
      framedGraphToViewport(c: { x: number; y: number }): { x: number; y: number };
    };
    const s = (window as unknown as { __sigma?: S }).__sigma;
    if (!s) return null;
    const rect = s.getContainer().getBoundingClientRect();
    let at: { x: number; y: number } | null = null;
    s.getGraph().forEachNode((n, a) => {
      if (a.label !== l) return;
      const d = s.getNodeDisplayData(n);
      if (!d) return;
      const v = s.framedGraphToViewport({ x: d.x, y: d.y });
      at = { x: rect.left + v.x, y: rect.top + v.y };
    });
    return at;
  }, label);
}

/** The capture whose ATT&CK page is shown: one with an attack in it. Falls back to CAPTURE. */
const ATTACK_CAPTURE = process.env.HERO_ATTACK_CAPTURE ?? 'hp-sub.pcap';
const QUESTION =
  process.env.HERO_QUESTION ??
  'Who logged in to the entrance camera over telnet? Give me a Wireshark filter for it.';

let fileId: string;
let attackFileId: string;

// Setup is not story: the capture analysed, its story written, and the monitored network's eight
// captures analysed. Minutes nobody should watch, so they run here with their own timeout.
test.beforeAll(async ({ request }) => {
  test.setTimeout(30 * 60_000);
  fileId = await ensureCapture(request);
  const list = await (await request.get('/api/v1/files?page=1&pageSize=200')).json();
  attackFileId =
    (list.data ?? []).find(
      (f: { fileName: string; status: string }) =>
        f.fileName === ATTACK_CAPTURE && f.status === 'completed'
    )?.fileId ?? fileId;
  await ensureStory(request, fileId);
  await seedNetwork(request, await seedWeekFiles(request));
});

test('README hero: the network diagram, then the screens around it', async ({ page }) => {
  await showPointer(page);
  // Smooth scrolling animates every jump; on video that is a slow, byte-heavy pan.
  await page.addInitScript(() => {
    window.addEventListener('DOMContentLoaded', () => {
      const style = document.createElement('style');
      style.textContent = 'html { scroll-behavior: auto !important; }';
      document.head.appendChild(style);
    });
  });

  timeline.start();
  await page.goto(`/analysis/${fileId}/network-diagram`);
  // The load, and going full screen, are fast-forwarded: the GIF opens on the map.
  const card = page.locator('[data-slot="card"]', { hasText: 'Topology Diagram' }).first();
  await timeline.fastForward('Loading the map', 1, async () => {
    await expect(page.locator('canvas.sigma-nodes')).toBeVisible({ timeout: 60_000 });
    await page.waitForTimeout(1200);
    await card.getByRole('button', { name: 'Fullscreen' }).click();
    await page.waitForTimeout(1500);
  });
  await page.waitForTimeout(400);

  // ── The map ─────────────────────────────────────────────────────────────────────────────────
  // Play the capture through: the window sweeps the activity bar, traffic flows on the edges.
  await showClick(page, page.getByRole('button', { name: 'Play through the capture' }));
  await page.waitForTimeout(1800);
  await showClick(page, page.getByRole('button', { name: 'Pause' }));
  await showClick(page, page.getByRole('button', { name: 'Show the whole capture' }));
  await page.waitForTimeout(300);

  // Zoom onto the guest network: one address, 10.20.20.51, held by two devices in turn.
  const phone = await nodeOnScreen(page, 'Visitors-iPhone');
  const other = await nodeOnScreen(page, 'Galaxy-A55');
  expect(phone && other, 'the two devices on 10.20.20.51 are not on the map').toBeTruthy();
  const mid = { x: (phone!.x + other!.x) / 2, y: (phone!.y + other!.y) / 2 - 60 };
  await page.mouse.move(mid.x, mid.y, { steps: 8 });
  for (let i = 0; i < 2; i++) {
    await page.mouse.wheel(0, -120);
    await page.waitForTimeout(120);
  }
  await page.waitForTimeout(600);

  // Open the visitor's phone: the second device on that address.
  const target = await nodeOnScreen(page, 'Visitors-iPhone');
  await page.mouse.move(target!.x, target!.y, { steps: 8 });
  await page.waitForTimeout(150);
  await page.mouse.click(target!.x, target!.y);
  await expect(page.getByRole('dialog').last()).toBeVisible({ timeout: 10_000 });
  await page.waitForTimeout(1300);
  await page.keyboard.press('Escape');
  await page.waitForTimeout(200);

  // Only the flagged traffic: the phone's telnet login to the entrance camera, framed.
  await showClick(page, page.locator('.ng-ctrl-btn[aria-label="Filters"]'));
  const unsafe = page.getByRole('button', { name: /^unsafe protocol/i });
  await expect(unsafe).toBeVisible({ timeout: 10_000 });
  await showClick(page, unsafe);
  await page.waitForTimeout(300);
  await page.keyboard.press('Escape');
  await page.waitForTimeout(200);
  await showClick(page, page.getByRole('button', { name: 'Fit view' }));
  await page.waitForTimeout(1100);
  await showClick(page, page.getByRole('button', { name: 'Exit fullscreen' }));
  await page.waitForTimeout(200);

  // ── Overview ────────────────────────────────────────────────────────────────────────────────
  // The counts and what needs a look, then where the traffic goes.
  await openSection(page, /^Overview/);
  await expect(page.getByRole('heading', { name: 'Where the traffic goes' })).toBeVisible({
    timeout: 30_000,
  });
  await page.waitForTimeout(1000);
  await showComponent(page.getByRole('heading', { name: 'Where the traffic goes' }));
  await page.waitForTimeout(900);

  // ── Conversations ───────────────────────────────────────────────────────────────────────────
  // Only what nDPI, Suricata or a rule flagged, and one opened.
  await openSection(page, /^Conversations/);
  const flagged = page.getByRole('button', { name: 'Flagged', exact: true });
  await expect(flagged).toBeVisible({ timeout: 30_000 });
  await page.waitForTimeout(150);
  await showClick(page, flagged);
  await page.waitForTimeout(300);
  const rows = page.locator('ul.ccl button.ccl-row');
  await expect(rows.first()).toBeVisible({ timeout: 10_000 });
  await showClick(page, rows.first());
  await page.waitForTimeout(1300);

  // ── Artifacts ───────────────────────────────────────────────────────────────────────────────
  // Everything the capture revealed in one place: the files it carried, the logins sent in the
  // clear (one revealed), and the websites visited.
  await openSection(page, /^Artifacts/);
  await expect(page.getByRole('navigation', { name: 'Artifact sections' })).toBeVisible({
    timeout: 30_000,
  });
  await page.waitForTimeout(1000);
  const artifactSection = (name: RegExp) =>
    page.getByRole('navigation', { name: 'Artifact sections' }).getByRole('button', { name });
  await showClick(page, artifactSection(/^Credentials/));
  const revealLogin = page.getByRole('button', { name: /^Reveal the password for / }).first();
  await expect(revealLogin).toBeVisible({ timeout: 10_000 });
  await page.waitForTimeout(500);
  await showClick(page, revealLogin);
  await expect(page.getByTestId('revealed-secret').first()).toBeVisible({ timeout: 10_000 });
  await page.waitForTimeout(1100);
  await showClick(page, artifactSection(/^Websites/));
  await page.waitForTimeout(1100);

  // ── Story ───────────────────────────────────────────────────────────────────────────────────
  // Written before the recording. Paged through quickly, top to bottom, then the chat: a question
  // the model answers by looking things up, each tool it used listed under the answer.
  await openSection(page, /^Story/);
  await expect(page.getByRole('navigation', { name: 'Story sections' })).toBeVisible({
    timeout: 30_000,
  });
  await page.waitForTimeout(900);
  await scrollThrough(page);
  await page.evaluate(() => window.scrollTo(0, 0));
  await showClick(page, page.getByRole('button', { name: 'Ask about this capture' }).first());
  const ask = page.getByRole('textbox', { name: 'Ask a question about this capture' });
  await ask.click();
  await ask.pressSequentially(QUESTION, { delay: 14 });
  await ask.press('Enter');
  // The model's thinking and its lookups are fast-forwarded (a local model takes a minute or more).
  await timeline.fastForward('The chat answering', 1, async () => {
    await expect(page.getByRole('button', { name: /^Used \d+ tools?/ }).last()).toBeVisible({
      timeout: 10 * 60_000,
    });
  });
  // Back to the start of the answer: the panel scrolls to its end when the answer lands.
  await page.evaluate(() => {
    const box = document.querySelector('.story-chat-messages');
    const answers = document.querySelectorAll('.story-chat-messages .chat-msg-ai');
    const last = answers[answers.length - 1] as HTMLElement | undefined;
    if (box && last) box.scrollTop = last.offsetTop - 8;
  });
  await page.waitForTimeout(1200);
  await showClick(page, page.getByRole('button', { name: /^Used \d+ tools?/ }).last());
  await page.waitForTimeout(1400);
  await showClick(page, page.getByRole('button', { name: 'Close the chat' }).first());
  await page.waitForTimeout(150);

  // ── MITRE ATT&CK ────────────────────────────────────────────────────────────────────────────
  // On a capture with an attack in it (ATTACK_CAPTURE): the tactics, one opened, and the attack
  // flow of the host that took part.
  if (attackFileId !== fileId) await page.goto(`/analysis/${attackFileId}/attack`);
  else await openSection(page, /^MITRE ATT&CK/);
  await expect(page.getByRole('heading', { name: 'Tactics' })).toBeVisible({ timeout: 30_000 });
  await page.waitForTimeout(900);
  const answered = page.getByRole('button', { name: /, Answered$/ }).first();
  if (await answered.isVisible().catch(() => false)) {
    await showClick(page, answered);
    await expect(page.getByRole('dialog').last()).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(1300);
    await page.keyboard.press('Escape');
    await page.waitForTimeout(200);
  }
  await showComponent(page.getByRole('heading', { name: 'Attack flow' }));
  await page.waitForTimeout(1400);

  // ── Monitor ─────────────────────────────────────────────────────────────────────────────────
  // The same analysis over eight weekly captures of one network: what changed in the latest, then
  // back through the captures one week at a time.
  await showClick(page, page.getByRole('link', { name: 'Monitor' }).first());
  await expect(page.getByRole('heading', { name: 'Monitored networks' })).toBeVisible();
  await page.waitForTimeout(150);
  await showClick(page, page.getByRole('link', { name: NETWORK_NAME }).first());
  await expect(page.getByRole('heading', { name: NETWORK_NAME })).toBeVisible({ timeout: 30_000 });
  await page.waitForTimeout(700);
  await showComponent(page.getByRole('heading', { name: /What changed in the latest capture/ }));
  await page.waitForTimeout(900);
  await openSection(page, /^Timeline/);
  await page.waitForTimeout(700);
  const earlier = page.getByRole('button', { name: 'Earlier capture' });
  for (let i = 0; i < 3; i++) {
    await showClick(page, earlier);
    await page.waitForTimeout(900);
  }
  // Off the page's controls, so the last frame isn't a hover state.
  await page.mouse.move(1560, 70, { steps: 6 });
  await page.waitForTimeout(300);

  timeline.write();
});
