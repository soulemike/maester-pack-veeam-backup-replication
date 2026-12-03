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
const coverage = JSON.parse(fs.readFileSync('pack/catalog/coverage.json', 'utf8'));
const expectedIds = coverage.Controls.map(control => control.TestId);
if (tests.length !== expectedIds.length || new Set(tests.map(test => test.Id)).size !== expectedIds.length || expectedIds.some(id => !tests.some(test => test.Id === id))) throw new Error('Expected every shipped classified native control');
if (native.Frameworks?.length || tests.some(test => test.Benchmark)) throw new Error('Evidence-only properties unexpectedly produced benchmark scoring');
const browser = await chromium.launch({ headless: true });
const checked = [];
try {
  const page = await browser.newPage({ viewport: { width: 1400, height: 1100 } });
  await page.route(/^https?:\/\//, route => route.abort()); // No report data sent externally.
  await page.goto(pathToFileURL(report).href, { waitUntil: 'domcontentloaded', timeout: 30000 });
  const overview = await page.locator('body').innerText();
  if (/requirements met|Compliance posture/i.test(overview)) throw new Error('Evidence-only metadata rendered as framework compliance');
  for (const test of tests) {
    await page.goto(pathToFileURL(report).href + '#/tests', { waitUntil: 'domcontentloaded', timeout: 30000 });
    await page.getByText(test.Id, { exact: true }).first().click({ timeout: 10000 });
    const header = page.locator('.mt-detail-head').last();
    await header.getByText(test.Result, { exact: true }).waitFor({ state: 'visible', timeout: 10000 });
    await page.getByRole('heading', { name: 'What this checks', exact: true }).waitFor({ state: 'visible' });
    await page.getByRole('heading', { name: 'References', exact: true }).waitFor({ state: 'visible' });
    const markdown = page.locator('.mt-md:visible');
    if (!await markdown.getByText('Framework alignment is supporting evidence only, not compliance.', { exact: false }).count()) throw new Error(`${test.Id}: missing visible alignment limitation`);
    await markdown.getByRole('heading', { name: 'Why this matters', exact: true }).waitFor({ state: 'visible' });
    for (const explanation of Object.values(coverage.WhyThisMatters[test.Id] || {})) {
      if (!await markdown.getByText(explanation, { exact: false }).count()) throw new Error(`${test.Id}: framework-specific explanation not rendered`);
    }
    if (await markdown.count() < 2 || await markdown.locator('ul').count() < 4) throw new Error(`${test.Id}: missing rendered lists`);
    const tables = markdown.first().locator('table');
    const hasComparison = await tables.locator('thead th').filter({ hasText: /^Result$/ }).count() > 0;
    const measuredCount = test.ResultDetail.TestResult.split('\n').filter(line => line.startsWith('| ') && /\| (?:✅ Passed|❌ Failed|🔎 Investigate) \|/u.test(line)).length;
    const multipleCards = (test.ResultDetail.TestResult.match(/^### (?:✅ Passed|❌ Failed|🔎 Investigate)/gm) || []).length > 1;
    if (multipleCards && !hasComparison) throw new Error(`${test.Id}: multi-item finding did not use a comparison table`);
    if (test.Id === 'MP.VBR.2003' || (test.Id === 'MP.VBR.2012' && !hasComparison)) {
      const administratorBlocked = test.Result === 'Investigate' && /Administrator profile is required; no request was sent\./.test(test.ResultDetail.TestResult);
      if (await tables.count() < (administratorBlocked ? 1 : 2)) throw new Error(`${test.Id}: missing current/required weekday grids`);
      for (const table of await tables.all()) {
        if ((await table.locator('thead th').allTextContents()).join(',') !== 'Mo,Tu,We,Th,Fr,Sa,Su') throw new Error(`${test.Id}: ambiguous weekday headings`);
        if (!/[✅❌🔎—]/u.test(await table.innerText())) throw new Error(`${test.Id}: missing weekday indicators`);
      }
    } else if (await tables.count()) {
      if (!hasComparison) throw new Error(`${test.Id}: unexpected finding table`);
      const expectedTables = Math.max(1, Math.ceil(measuredCount / 20));
      if (await tables.count() !== expectedTables) throw new Error(`${test.Id}: expected ${expectedTables} comparison table(s)`);
      const rowCount = await tables.locator('tbody tr').count();
      const optOut = ['MP.VBR.2014', 'MP.VBR.2015', 'MP.VBR.2016'].includes(test.Id) && test.Result === 'Investigate' && rowCount === 1;
      const minimumRows = test.Id === 'MP.VBR.2014' ? 2 : 3;
      if (!optOut && rowCount < minimumRows) throw new Error(`${test.Id}: comparison table has too few evaluated items plus the required row`);
      if (!optOut && !/✅ Passed|❌ Failed|🔎 Investigate/u.test(await tables.innerText())) throw new Error(`${test.Id}: missing per-item results`);
      if (['MP.VBR.2010', 'MP.VBR.2011'].includes(test.Id)) {
        for (const table of await tables.all()) {
          const headings = await table.locator('thead th').allTextContents();
          if (headings.join(',') !== 'Job,Result,Retention') throw new Error(`${test.Id}: retention comparison columns are inconsistent`);
        }
      }
      const requiredLabel = test.Id === 'MP.VBR.4011' ? 'Review guidance' : 'Required state';
      for (const table of await tables.all()) {
        const required = table.locator('tbody tr').first();
        if (!await required.getByText(requiredLabel, { exact: true }).count()) throw new Error(`${test.Id}: missing nearby required-state row`);
      }
      const headings = await tables.first().locator('thead th').allTextContents();
      const resultIndex = headings.indexOf('Result');
      const rows = await tables.locator('tbody tr').all();
      for (let index = 0; index < rows.length; index++) {
        const cells = await rows[index].locator('td').allTextContents();
        if (cells.length !== headings.length) throw new Error(`${test.Id}: inconsistent comparison row width`);
        if (cells[0] === requiredLabel) {
          if (cells[resultIndex] !== '—') throw new Error(`${test.Id}: required state was counted as an evaluated item`);
          continue;
        }
        if (test.Id === 'MP.VBR.4011' && cells[resultIndex] !== '🔎 Investigate') throw new Error('4011 advisory review produced a pass/fail row');
        if (test.Id === 'MP.VBR.3002' && cells[headings.indexOf('Canceled')] === 'Yes' && cells[resultIndex] !== '❌ Failed') throw new Error('3002 table canceled session did not fail');
      }
    }
    const links = markdown.locator('a[href^="https://helpcenter.veeam.com/"]');
    if (!await links.count() || !await links.first().isVisible()) throw new Error(`${test.Id}: Veeam reference not visible in Finding tab`);
    const finding = markdown.first();
    const text = await finding.innerText();
    if (/<br>|Assessment:/.test(text) || !text.includes('Current state') || !text.includes('Required state')) throw new Error(`${test.Id}: invalid rendered finding`);
    if (test.Id === 'MP.VBR.2011' && text.includes('Retention mode: Days')) {
      if (test.Result !== 'Investigate' || !text.includes('Not comparable to this control')) throw new Error('2011 unit mismatch is unclear');
    }
    if (test.Id === 'MP.VBR.2011' && hasComparison) {
      const mismatched = tables.locator('tbody tr').filter({ hasText: 'Not comparable' });
      const count = await mismatched.count();
      if (count && !text.includes('Not comparable to this control')) throw new Error('2011 table omitted its unit-mismatch explanation');
      for (const row of await mismatched.all()) {
        const result = await row.locator('td').nth(1).innerText();
        if (result !== '🔎 Investigate') throw new Error('2011 table marked a non-comparable unit as conformant');
      }
      if (count && count === measuredCount && test.Result !== 'Investigate') throw new Error('2011 all-unit-mismatch table did not investigate');
    }
    if (test.Id === 'MP.VBR.4011' && test.Result !== 'Investigate') throw new Error('4011 advisory review produced a pass/fail verdict');
    if (test.Id === 'MP.VBR.3002' && text.includes('Canceled: Yes') && test.Result !== 'Failed') throw new Error('3002 canceled session did not fail');
    checked.push({ Id: test.Id, Result: test.Result, ListsRendered: true, VeeamReferencesVisible: true });
  }
  await page.close();
} finally {
  await browser.close();
}
const output = process.argv[3] || '.tools/report-ui-result.json';
fs.writeFileSync(output, JSON.stringify({ Report: report, AllControlsRendered: true, ControlCount: expectedIds.length, Checks: checked }, null, 2));
console.log(`Browser verified all ${expectedIds.length} controls: framework explanations, lists, current/required states and verdicts. ${output}`);
