// Optional, isolated QA: install Playwright 1.56.1 under .tools/report-browser-qa.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const require = createRequire(path.resolve('.tools/report-browser-qa/package.json'));
const { chromium } = require('playwright');
const input = process.argv[2] || JSON.parse(fs.readFileSync('.tools/report-validation-result.json', 'utf8')).Native.FullReport;
const report = path.resolve(input);
const native = JSON.parse(fs.readFileSync(report.replace(/\.html$/, '.json'), 'utf8'));
const tests = native.Tests.filter(test => /^MP\.VBR\./.test(test.Id));
if (tests.length !== 17) throw new Error('Expected exactly 17 native controls');
const browser = await chromium.launch({ headless: true });
const checked = [];
try {
  const page = await browser.newPage({ viewport: { width: 1400, height: 1100 } });
  await page.route(/^https?:\/\//, route => route.abort()); // No report data sent externally.
  for (const test of tests) {
    await page.goto(pathToFileURL(report).href + '#/tests', { waitUntil: 'domcontentloaded', timeout: 30000 });
    await page.getByText(test.Id, { exact: true }).first().click({ timeout: 10000 });
    const header = page.locator('.mt-detail-head').last();
    await header.getByText(test.Result, { exact: true }).waitFor({ state: 'visible', timeout: 10000 });
    await page.getByRole('heading', { name: 'What this checks', exact: true }).waitFor({ state: 'visible' });
    await page.getByRole('heading', { name: 'References', exact: true }).waitFor({ state: 'visible' });
    const markdown = page.locator('.mt-md:visible');
    if (await markdown.count() < 2 || await markdown.locator('ul').count() < 4) throw new Error(`${test.Id}: missing rendered lists`);
    if (await markdown.locator('table').count()) throw new Error(`${test.Id}: finding still uses a table`);
    const links = markdown.locator('a[href^="https://helpcenter.veeam.com/"]');
    if (!await links.count() || !await links.first().isVisible()) throw new Error(`${test.Id}: Veeam reference not visible in Finding tab`);
    const finding = markdown.first();
    const text = await finding.innerText();
    if (/<br>|Assessment:/.test(text) || !text.includes('Current state') || !text.includes('Required state')) throw new Error(`${test.Id}: invalid rendered finding`);
    if (test.Id === 'MP.VBR.2011' && text.includes('Retention mode: Days')) {
      if (test.Result !== 'Investigate' || !text.includes('Not comparable to this control')) throw new Error('2011 unit mismatch is unclear');
    }
    if (test.Id === 'MP.VBR.4011' && text.includes('Application-aware setting: Disabled') && test.Result !== 'Failed') throw new Error('4011 disabled setting did not fail');
    if (test.Id === 'MP.VBR.3002' && text.includes('Canceled: Yes') && test.Result !== 'Failed') throw new Error('3002 canceled session did not fail');
    checked.push({ Id: test.Id, Result: test.Result, ListsRendered: true, VeeamReferencesVisible: true });
  }
  await page.close();
} finally {
  await browser.close();
}
const output = process.argv[3] || '.tools/report-ui-result.json';
fs.writeFileSync(output, JSON.stringify({ Report: report, All17Rendered: true, Checks: checked }, null, 2));
console.log(`Browser verified all 17 controls: lists, visible MD references, current/required states and verdicts. ${output}`);
