// Optional offline browser QA. Pass the EnvironmentSummaryReport path returned by Native.ps1.
import { createRequire } from 'node:module';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const require = createRequire(path.resolve('.tools/report-browser-qa/package.json'));
const { chromium } = require('playwright');
if (!process.argv[2]) throw new Error('Pass the synthetic EnvironmentSummaryReport HTML path.');
const verifyTheme = process.argv.includes('--theme');
const liveReport = process.argv.includes('--live');
const browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE });
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, colorScheme: 'light' });
  await page.route(/^https?:\/\//, route => route.abort());
  if (verifyTheme) await page.addInitScript(() => { if (location.protocol === 'file:') localStorage.setItem('theme', 'light'); });
  await page.goto(pathToFileURL(path.resolve(process.argv[2])).href, { waitUntil: 'domcontentloaded' });
  await page.getByText('Veeam Backup & Replication Checks', { exact: true }).first().click({ timeout: 10000 });
  await page.getByRole('link', { name: 'Environment Summary', exact: true }).first().click({ timeout: 10000 });
  const summary = page.frameLocator('iframe[title="Environment Summary"]');
  await summary.getByRole('heading', { name: 'Environment Summary' }).waitFor({ timeout: 10000 });
  if (!liveReport) {
    await summary.getByRole('row', { name: 'Backups 101 Showing first 100 rows' }).waitFor();
    await summary.getByText('Managed servers (1 of 1)', { exact: true }).click();
    await summary.getByRole('cell', { name: '<synthetic-host>', exact: true }).waitFor();
    if (await summary.locator('synthetic-host').count()) throw new Error('API text was parsed as markup.');
  }
  await page.getByRole('link', { name: 'Environment Topology', exact: true }).first().click({ timeout: 10000 });
  const topology = page.frameLocator('iframe[title="Environment Topology"]');
  await topology.getByRole('heading', { name: 'Environment Topology' }).waitFor({ timeout: 10000 });
  await topology.getByRole('img', { name: /Infrastructure and integrations/ }).waitFor();
  if (!liveReport) {
    await topology.getByText('Backup proxies → Managed servers: Runs on (2)', { exact: true }).click();
    await topology.getByRole('cell', { name: /<synthetic-host> server-1/ }).waitFor();
  }
  if (verifyTheme) {
    const toggle = page.getByRole('button', { name: 'Switch between light and dark' });
    for (const name of ['Environment Topology', 'Environment Summary']) {
      await page.getByRole('link', { name, exact: true }).first().click();
      const inventory = page.frameLocator(`iframe[title="${name}"]`);
      for (const scheme of ['dark', 'light']) {
        await page.emulateMedia({ colorScheme: scheme === 'dark' ? 'light' : 'dark' });
        if (await page.locator('html').evaluate(root => root.classList.contains('dark')) !== (scheme === 'dark')) await toggle.click();
        // Heading readiness and computed color scheme must both come from the iframe.
        await page.locator(`iframe[title="${name}"][srcdoc*="color-scheme:${scheme}"]`).waitFor({ state: 'attached' });
        await inventory.getByRole('heading', { name }).waitFor();
        const [popup] = await Promise.all([page.waitForEvent('popup'), page.getByRole('button', { name: 'Open in new tab' }).click()]);
        try {
          const standalone = popup.frameLocator('iframe');
          await standalone.getByRole('heading', { name }).waitFor();
          for (const frame of [inventory, standalone]) {
            const actual = await frame.locator('html').evaluate(el => getComputedStyle(el).colorScheme);
            if (actual !== scheme) throw new Error(`${name} did not use Maester's ${scheme} mode: ${actual}`);
          }
        } finally { await popup.close(); }
      }
    }
  }
  console.log(verifyTheme ? 'Both inventory tabs match Maester in light and dark mode, including popups.' :
    'Both environment tabs are navigable; the SVG topology and relationship details render.');
} finally {
  await browser.close();
}
