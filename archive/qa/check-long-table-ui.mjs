// Browser QA for the evaluator-derived 41-job native preview (never synthetic HTML rows).
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const require = createRequire(path.resolve('.tools/report-browser-qa/package.json'));
const { chromium } = require('playwright');
const report = path.resolve(process.argv[2] || JSON.parse(fs.readFileSync('.tools/report-validation-result.json', 'utf8')).Native.LongTableReport);
const native = JSON.parse(fs.readFileSync(report.replace(/\.html$/, '.json'), 'utf8'));
const test = native.Tests.find(row => row.Id === 'MP.VBR.2010');
if (!test || test.Result !== 'Failed') throw new Error('Expected a native 2010 failing verdict from the 41-job fixture');
const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 1400, height: 900 } });
  try {
    await page.route(/^https?:\/\//, route => route.abort());
    await page.goto(pathToFileURL(report).href + '#/tests', { waitUntil: 'domcontentloaded', timeout: 30000 });
    await page.getByText('MP.VBR.2010', { exact: true }).first().click({ timeout: 10000 });
    const finding = page.locator('.mt-md:visible').first();
    const tables = finding.locator('table');
    if (await tables.count() !== 3) throw new Error('Expected three rendered comparison tables');
    let assessed = 0;
    for (const [index, table] of (await tables.all()).entries()) {
      const headings = await table.locator('thead th').allTextContents();
      if (headings.join(',') !== 'Job,Result,Retention') throw new Error('Missing repeated table headings');
      const rows = table.locator('tbody tr');
      if (!await rows.first().getByText('Required state', { exact: true }).count()) throw new Error('Required state not adjacent to heading');
      const expected = index === 2 ? 1 : 20;
      if (await rows.count() !== expected + 1) throw new Error('Rendered chunk has an incorrect number of assessed jobs');
      assessed += expected;
    }
    if (assessed !== 41 || await tables.last().locator('tbody tr').last().getByText('❌ Failed').count() !== 1) throw new Error('Evaluator results did not survive chunking');
    if (await finding.locator('a[href^="https://invalid.example"]').count()) throw new Error('Escaped job name became a link');
    const displayedName = (await tables.nth(1).locator('tbody tr').nth(1).innerText()).replace(/\\([.()])/g, '$1');
    if (!displayedName.includes('Synthetic | [name](https://invalid.example)')) throw new Error('Escaped job name was not displayed');
    console.log('Browser verified 41 evaluator-derived rows across three headed tables; required rows and escaped job name rendered safely.');
  } finally { await page.close(); }
} finally { await browser.close(); }
