import { chromium } from 'playwright';
const base = 'http://localhost:8888';
const out = '/tmp/claude-1000/s/825840980912/scratchpad/shots';
const f = '8aa1bec7-cfbc-46bc-acfb-393fd725f6bb';
const net = '5818a692-20a8-44e3-8975-af7058882a6d';
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
const errors = [];
page.on('pageerror', e => errors.push(String(e)));
page.on('console', m => { if (m.type() === 'error') errors.push(m.text().slice(0, 200)); });
async function shot(name, url, after) {
  await page.goto(base + url, { waitUntil: 'domcontentloaded' });
  await page.waitForTimeout(3500);
  if (after) { try { await after(); } catch (e) { errors.push(name + ': ' + e.message.slice(0, 150)); } await page.waitForTimeout(1200); }
  await page.screenshot({ path: `${out}/${name}.png` });
}
await shot('01-home', '/');
await shot('02-home-menu', '/', () => page.locator('[aria-label^="More for"]').first().click());
await shot('03-overview', `/analysis/${f}`);
await shot('04-conversations', `/analysis/${f}/conversations`);
await shot('05-network', `/analysis/${f}/network`);
await shot('06-monitor', '/monitor');
await shot('07-monitor-detail', `/monitor/${net}`);
await shot('08-settings', '/settings');
await shot('09-dark', `/analysis/${f}`, async () => { await page.getByRole('button', { name: /mode — click/ }).click(); });
await page.getByRole('button', { name: /mode — click/ }).click().catch(() => {});
await page.getByRole('button', { name: /mode — click/ }).click().catch(() => {});
console.log(errors.slice(0, 30).join('\n'));
await browser.close();
