import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
const require = createRequire(path.resolve('.tools/report-browser-qa/package.json'));
const { chromium } = require('playwright');
const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
try {
  const findings = [];
  for (const file of process.argv.slice(2)) {
    const data = JSON.parse(fs.readFileSync(file.replace(/\.html$/, '.json'), 'utf8'));
    const selected = data.Tests.filter(test => /^MP\.VBR\.201[456]$/.test(test.Id) && test.Result === 'Passed');
    if (selected.length !== 1) throw new Error('Expected one configured, passing design control');
    const page = await browser.newPage();
    try {
      await page.route(/^https?:\/\//, route => route.abort());
      await page.goto(pathToFileURL(path.resolve(file)).href + '#/tests');
      await page.getByText(selected[0].Id, { exact: true }).first().click();
      const tables = page.locator('.mt-md:visible').first().locator('table');
      if (await tables.count() === 0) throw new Error('Design finding has no rendered table');
      const text = await page.locator('.mt-md:visible').allTextContents();
      const content = text.join('\n');
      if (!content.includes('Required state') || !content.includes('Full identifiers')) throw new Error('Missing requirements or traceability');
      if (/malformed-secret-selector|SENTINEL|vcenter/.test(content)) throw new Error('Raw selector or private fixture leaked');
      if (!content.includes('Passed')) throw new Error('Missing per-item verdict');
      findings.push({ File: file, RenderedTables: await tables.count(), Verified: true });
    } finally { await page.close(); }
  }
  if (findings.length !== 4) throw new Error('Expected four configured job-design reports');
  fs.writeFileSync('.tools/ga-job-design-ui.json', JSON.stringify(findings, null, 2));
  console.log('Browser verified four configured job-design tables and full identifiers.');
} finally { await browser.close(); }
