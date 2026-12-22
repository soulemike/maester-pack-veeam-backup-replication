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
const tests = native.Tests.filter(test => /^MP\.VBR\./.test(test.Id) && test.Id !== 'MP.VBR.0001');
const coverage = JSON.parse(fs.readFileSync('pack/catalog/coverage.json', 'utf8'));
const expectedIds = coverage.Controls.map(control => control.TestId);
if (tests.length !== expectedIds.length || new Set(tests.map(test => test.Id)).size !== expectedIds.length || expectedIds.some(id => !tests.some(test => test.Id === id))) throw new Error('Expected every shipped classified native control');
const placeholders = new Set(coverage.Controls.filter(control => control.Execution === 'AlwaysSkipped').map(control => control.TestId));
if (tests.some(test => test.Result === 'Skipped' && !placeholders.has(test.Id) && test.Id !== 'MP.VBR.2011') || placeholders.size !== 7 || tests.length !== expectedIds.length) throw new Error('Only seven host placeholders and the conditional 2011 migration check may skip');
if (native.Frameworks?.some(framework => /host|windows benchmark|unassessed/i.test(framework.Name || ''))) throw new Error('Source evidence was labeled as a host benchmark');
const browser = await chromium.launch({ headless: true });
const checked = [];
try {
  const page = await browser.newPage({ viewport: { width: 1400, height: 1100 } });
  await page.route(/^https?:\/\//, route => route.abort()); // No report data sent externally.
  await page.goto(pathToFileURL(report).href, { waitUntil: 'domcontentloaded', timeout: 30000 });
  const overview = await page.locator('body').innerText();
  if (/OS instance validated|Windows host compliant|unassessed requirements passed/i.test(overview)) throw new Error('Source observations rendered as host compliance');
  for (const test of tests) {
    await page.goto(pathToFileURL(report).href + '#/tests', { waitUntil: 'domcontentloaded', timeout: 30000 });
    await page.getByText(test.Id, { exact: true }).first().click({ timeout: 10000 });
    const header = page.locator('.mt-detail-head').last();
    await header.getByText(test.Result, { exact: true }).waitFor({ state: 'visible', timeout: 10000 });
    if (placeholders.has(test.Id)) {
      if (test.Result !== 'Skipped' || test.Benchmark || test.Severity !== 'Info' || !/Windows|not assessed/i.test(test.ResultDetail?.TestResult || '')) throw new Error(`${test.Id}: placeholder was evaluated or omitted skip explanation`);
      if (!await page.getByText('Windows-host validation is not implemented; no OS instance was inspected.', { exact: false }).count()) throw new Error(`${test.Id}: native custom skip reason is not visible`);
      checked.push({ Id: test.Id, Result: test.Result, WindowsPlaceholder: true });
      continue;
    }
    if (test.Id === 'MP.VBR.2011' && test.Result === 'Skipped') {
      if (!/All assessed jobs use day-based retention/.test(test.ResultDetail?.TestResult || '') || !await page.getByText('All assessed jobs use day-based retention', { exact: false }).count()) throw new Error('2011 skipped without visible verified all-day-based scope');
      checked.push({ Id: test.Id, Result: test.Result, DayBasedRetention: true });
      continue;
    }
    await page.getByRole('heading', { name: 'What this checks', exact: true }).waitFor({ state: 'visible' });
    await page.getByRole('heading', { name: 'References', exact: true }).waitFor({ state: 'visible' });
    const markdown = page.locator('.mt-md:visible');
    if (!await markdown.getByText('Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification.', { exact: false }).count()) throw new Error(`${test.Id}: missing visible alignment limitation`);
    if (test.Benchmark) {
      if (!Object.values(coverage.NativeFrameworkKeys).includes(test.Benchmark.Framework) || !/not benchmark compliance/.test(test.Benchmark.AssessmentScope || '')) throw new Error(`${test.Id}: native benchmark lost its evidence-only scope`);
      if (!await markdown.first().getByText('Framework scope:', { exact: false }).count()) throw new Error(`${test.Id}: mapped finding omitted scope disclaimer`);
    }
    await markdown.getByRole('heading', { name: 'Why this matters', exact: true }).waitFor({ state: 'visible' });
    for (const explanation of Object.values(coverage.WhyThisMatters[test.Id] || {})) {
      if (!await markdown.getByText(explanation, { exact: false }).count()) throw new Error(`${test.Id}: framework-specific explanation not rendered`);
    }
    if (await markdown.count() < 2 || await markdown.locator('ul').count() < 2) throw new Error(`${test.Id}: missing rendered explanatory content`);
    const tables = markdown.first().locator('table');
    const hasComparison = await tables.locator('thead th').filter({ hasText: /^Result$/ }).count() > 0;
    const measuredCount = test.ResultDetail.TestResult.split('\n').filter(line => line.startsWith('| ') && /\| (?:✅ Passed|❌ Failed|🔎 Investigate(?: \([^)]*\))*|✅ Veeam-reported OK|❌ Veeam-reported violation) \|/u.test(line)).length;
    const multipleCards = (test.ResultDetail.TestResult.match(/^### (?:✅ Passed|❌ Failed|🔎 Investigate)/gm) || []).length > 1;
    if (multipleCards && !hasComparison) throw new Error(`${test.Id}: multi-item finding did not use a comparison table`);
    if (test.Id === 'MP.VBR.2003' || (test.Id === 'MP.VBR.2012' && !hasComparison)) {
      const administratorBlocked = test.Result === 'Investigate' && /Administrator permissions required/.test(test.ResultDetail.TestResult);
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
      const optOut = (['MP.VBR.2014', 'MP.VBR.2015', 'MP.VBR.2016'].includes(test.Id) || (['MP.VBR.4020','MP.VBR.4030','MP.VBR.4031'].includes(test.Id) && measuredCount === 0)) && test.Result === 'Investigate' && rowCount === 1;
      const minimumRows = test.Id === 'MP.VBR.2014' ? 2 : 3;
      if (!optOut && rowCount < (['MP.VBR.4020','MP.VBR.4030','MP.VBR.4031'].includes(test.Id) ? 2 : minimumRows)) throw new Error(`${test.Id}: comparison table has too few evaluated items plus the required row`);
      if (!optOut && !/✅ Passed|❌ Failed|🔎 Investigate|✅ Veeam-reported OK|❌ Veeam-reported violation/u.test((await tables.allTextContents()).join('\n'))) throw new Error(`${test.Id}: missing per-item results`);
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
          if (test.Id !== 'MP.VBR.4020' && cells[resultIndex] !== '—') throw new Error(`${test.Id}: required state was counted as an evaluated item`);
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
    if (test.ResultDetail.TestResult.trimStart().startsWith('> **⚠ Administrator permissions required')) {
      const notice = finding.locator('blockquote').filter({ hasText: 'Administrator permissions required' });
      if (test.Result !== 'Investigate' || await notice.count() !== 1 || !await notice.isVisible()) throw new Error(`${test.Id}: reader administrator notice is not visible`);
      const noticeText = await notice.innerText();
      if (!(noticeText.includes('Administrator-only evidence collection was explicitly restricted for this run, so that evidence was not requested.') || noticeText.includes('HTTP 403')) || !noticeText.includes('approved identity authorized for the required endpoint') || !noticeText.includes('administrator opt-in') || !noticeText.includes('Backup Administrator')) throw new Error(`${test.Id}: access notice does not explain unavailable evidence and how to collect it`);
    }
    if (/<br>|Assessment:/.test(text) || !text.includes('Current state') || !text.includes('Required state')) throw new Error(`${test.Id}: invalid rendered finding`);
    if (test.Id === 'MP.VBR.4033') {
      if (!['Passed', 'Failed'].includes(test.Result) || test.Severity !== 'High' || test.Benchmark) throw new Error('4033: unsupported PQC verdict or classification');
      if (await tables.count() !== 1 || (await tables.first().locator('thead th').allTextContents()).join(',') !== 'Dimension,Current,Required,Result,Reason') throw new Error('4033: PQC dimension table is missing');
      const pqRows = await tables.first().locator('tbody tr').all();
      const names = await Promise.all(pqRows.map(async row => (await row.locator('td').first().innerText()).trim()));
      if (pqRows.length !== 7 || names.join(',') !== 'Required state,Observation,Trust,Protocol,RecordProtection,DataKeyExchange,CertificateSignatures') throw new Error('4033: six observed dimensions plus guidance required');
      if (!text.includes('not independently verified') || !text.includes('Observed HTTPS listener TLS only') || !text.includes('Negotiated key exchange:')) throw new Error('4033: observation scope, revocation or key exchange missing');
      const evidenceText = JSON.stringify(test.ResultDetail);
      if (/CertificateRaw(?:Data|Bytes)?|PRIVATE_[A-Z_]+|(?:https?:\/\/)[^\s<>]+@|(?:Bearer\s+[A-Za-z0-9._-]+)/i.test(evidenceText)) throw new Error('4033: raw certificate or credential appeared in finding');
    }
    if (['MP.VBR.2010', 'MP.VBR.2011'].includes(test.Id)) {
      const legacy = hasComparison ? tables.locator('tbody tr').filter({ hasText: 'Upgrade to day-based retention' }) : null;
      if ((legacy && await legacy.count()) || text.includes('Retention mode: Restore points')) {
        if (test.Result !== 'Failed' || !text.includes('Upgrade')) throw new Error('Legacy retention did not fail with migration guidance');
        for (const row of legacy ? await legacy.all() : []) {
          if (await row.locator('td').nth(1).innerText() !== '❌ Failed') throw new Error('Restore-point-based job did not fail');
        }
      }
    }
    if (test.Id === 'MP.VBR.4011' && test.Result !== 'Investigate') throw new Error('4011 advisory review produced a pass/fail verdict');
    if (['MP.VBR.4030','MP.VBR.4031','MP.VBR.4032'].includes(test.Id) && (test.Result !== 'Investigate' || test.Severity !== 'Info')) throw new Error(`${test.Id}: identity/provenance review produced a compliance verdict`);
    if (test.Id === 'MP.VBR.4020') {
      if (test.Result === 'Passed' || !text.includes('VEEAM-REPORTED') || !text.includes('not proof of association')) throw new Error('4020 source association or aggregate guard missing');
      if ((await tables.first().locator('thead th').allTextContents()).join(',') !== 'API check name / ID,Veeam-reported status,Result' || /Duplicates \/ conflicts|No unresolved conflict/.test(text)) throw new Error('4020 redundant conflict column remains');
    }
    if (test.Id === 'MP.VBR.1003' && (!text.includes('VEEAM-REPORTED') || !text.includes('Run-health result:') || !text.includes('Warning policy:'))) throw new Error('1003 explicit run health or warning policy missing');
    if (test.Id === 'MP.VBR.3002' && text.includes('Canceled: Yes') && test.Result !== 'Failed') throw new Error('3002 canceled session did not fail');
    checked.push({ Id: test.Id, Result: test.Result, ListsRendered: true, VeeamReferencesVisible: true });
  }
  if (/PRIVATE_FINDING_NOTE_SENTINEL|SECRET_OTHER_NOTE|PRIVATE_IDENTITY_PASSWORD_SENTINEL|PRIVATE_APPLICATION_SECRET_SENTINEL/.test(JSON.stringify(native) + overview)) throw new Error('Private analyzer or identity source field leaked into native report');
  await page.close();
} finally {
  await browser.close();
}
const output = process.argv[3] || '.tools/report-ui-result.json';
fs.writeFileSync(output, JSON.stringify({ Report: report, AllControlsRendered: true, ControlCount: expectedIds.length, Checks: checked }, null, 2));
console.log(`Browser verified all ${expectedIds.length} controls: framework explanations, lists, current/required states and verdicts. ${output}`);
