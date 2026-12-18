import assert from 'node:assert/strict';
import { access, copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { atom, buildSite, escape, validate, validateStatus } from '../scripts/build-site.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const config = JSON.parse(await readFile(path.join(root, 'security/site.json'), 'utf8'));
const example = () => ({
  id: 'VO-SA-2026-001',
  title: 'Test fixture only: <unsafe> & "quoted"',
  summary: 'Synthetic test data, not a published vulnerability.',
  published: '2026-10-20T09:00:00Z',
  updated: '2026-10-20T10:00:00Z',
  severity: 'high',
  status: 'resolved',
  affected: [{ product: 'Vision One (test fixture)', versions: 'Example range only', fixedVersions: ['test-fixed'], action: 'Test action' }],
  impact: 'Test impact', remediation: 'Test remediation', workarounds: [],
  references: [{ title: 'Official releases', url: `${config.repository}/releases` }], cves: [],
});

async function fixtureSite(t, advisories, cssSuffix = '') {
  const workspace = await mkdtemp(path.join(os.tmpdir(), 'vision-one-security-site-'));
  t.after(() => rm(workspace, { recursive: true, force: true }));
  const source = path.join(workspace, 'source');
  const output = path.join(workspace, 'dist');
  await mkdir(path.join(source, 'security'), { recursive: true });
  await mkdir(path.join(source, 'assets'), { recursive: true });
  await writeFile(path.join(source, 'security/site.json'), JSON.stringify(config));
  await writeFile(path.join(source, 'security/advisories.json'), JSON.stringify(advisories));
  await copyFile(path.join(root, 'security/status.json'), path.join(source, 'security/status.json'));
  await copyFile(path.join(root, 'security/site.css'), path.join(source, 'security/site.css'));
  if (cssSuffix) {
    const cssPath = path.join(source, 'security/site.css');
    await writeFile(cssPath, (await readFile(cssPath, 'utf8')) + cssSuffix);
  }
  await copyFile(path.join(root, 'assets/vision-one-logo.svg'), path.join(source, 'assets/vision-one-logo.svg'));
  await copyFile(path.join(root, 'assets/en-co-logo.png'), path.join(source, 'assets/en-co-logo.png'));
  await buildSite({ source, output });
  return output;
}

test('the configured public archive validates without publishing fabricated advisories', async () => {
  const advisories = JSON.parse(await readFile(path.join(root, 'security/advisories.json'), 'utf8'));
  assert.doesNotThrow(() => validate(config, advisories));
  assert.equal(config.contact, 'admin@energy-control.it');
});

test('HTML and XML text is escaped', () => {
  assert.equal(escape(`<a href="x">'&`), '&lt;a href=&quot;x&quot;&gt;&#39;&amp;');
});

test('advisory IDs cannot become filesystem paths or be duplicated', () => {
  assert.throws(() => validate(config, [{ ...example(), id: '../../outside' }]), /ID/);
  assert.throws(() => validate(config, [example(), example()]), /duplicate/);
});

test('reference and base URLs reject executable schemes and credentials', () => {
  for (const href of ['javascript:alert(1)', 'http://example.com', 'https://secret:password@example.com']) {
    const advisory = example();
    advisory.references[0].url = href;
    assert.throws(() => validate(config, [advisory]), /HTTPS/);
  }
  assert.throws(() => validate({ ...config, baseUrl: 'https://example.com/path' }, []), /baseUrl/);
});

test('advisory timestamps are real UTC dates and revisions cannot predate publication', () => {
  for (const updated of ['2026-02-30T10:00:00Z', 'not-a-date', '2026-10-19T10:00:00Z']) {
    assert.throws(() => validate(config, [{ ...example(), updated }]), /timestamp|precedes/);
  }
});

test('version applicability, severity, status, CVE and scores require explicit valid data', () => {
  for (const patch of [{ affected: [] }, { severity: 'unknown' }, { status: 'unknown' }, { cves: ['unassigned'] }, { cvss: 11 }, { cvss: -1 }]) {
    assert.throws(() => validate(config, [{ ...example(), ...patch }]));
  }
  assert.doesNotThrow(() => validate(config, [{ ...example(), cvss: 7.5 }]));
  assert.doesNotThrow(() => validate(config, [{ ...example(), severity: 'not-rated' }]));
});

test('review snapshots require a valid date and nonnegative audit-entry counts', () => {
  const review = { reviewedAt: '2026-10-20T13:23:33Z', productVersion: '27.2.2', checks: [{ component: 'Test', scope: 'npm only', entries: 0, assessment: 'Scoped result' }] };
  assert.doesNotThrow(() => validateStatus(review));
  assert.throws(() => validateStatus({ ...review, reviewedAt: 'invalid' }));
  assert.throws(() => validateStatus({ ...review, checks: [] }));
  assert.throws(() => validateStatus({ ...review, checks: [{ ...review.checks[0], entries: -1 }] }));
  assert.throws(() => validateStatus({ ...review, checks: [{ ...review.checks[0], entries: 1.5 }] }));
});

test('rating sources and assessment paragraphs cannot contain arbitrary structures', () => {
  for (const patch of [{ severitySource: '<script>' }, { assessment: 'not an array' }, { assessment: [] }, { assessment: [''] }, { assessment: [null] }]) {
    assert.throws(() => validate(config, [{ ...example(), ...patch }]));
  }
  assert.doesNotThrow(() => validate(config, [{ ...example(), severitySource: 'upstream', assessment: ['Reviewed scope'] }]));
});

test('reviewed versions require explicit nonempty distinct labels', () => {
  for (const reviewedVersions of ['27.2.2', [], [''], [null], ['27.2.2', '27.2.2']]) {
    assert.throws(() => validate(config, [{ ...example(), reviewedVersions }]));
  }
  assert.doesNotThrow(() => validate(config, [{ ...example(), reviewedVersions: ['27.2.1', '27.2.2'] }]));
});

test('an empty feed is valid structured Atom without invented entries', () => {
  const xml = atom(config, []);
  assert.match(xml, /^<\?xml version="1.0"/);
  assert.match(xml, /xmlns="http:\/\/www.w3.org\/2005\/Atom"/);
  assert.match(xml, /<updated>2026-10-20T00:00:00Z<\/updated>/);
  assert.doesNotMatch(xml, /<entry>/);
});

test('advisory revisions retain their Atom identity and original publication date', () => {
  const first = example();
  const revised = { ...first, updated: '2026-10-21T11:00:00Z' };
  const originalXml = atom(config, [first]);
  const revisedXml = atom(config, [revised]);
  const entryId = (xml) => xml.match(/<entry><id>(.*?)<\/id>/)[1];
  assert.equal(entryId(originalXml), entryId(revisedXml));
  assert.match(revisedXml, /<published>2026-10-20T09:00:00Z<\/published>/);
  assert.match(revisedXml, /<updated>2026-10-21T11:00:00Z<\/updated>/);
  assert.match(revisedXml, /&lt;unsafe&gt; &amp; &quot;quoted&quot;/);
  assert.doesNotMatch(revisedXml, /<unsafe>/);
});

test('the complete empty site includes reporting, feed, privacy and public asset links', async (t) => {
  const output = await fixtureSite(t, []);
  const html = await readFile(path.join(output, 'index.html'), 'utf8');
  const archive = await readFile(path.join(output, 'advisories/index.html'), 'utf8');
  assert.match(html, /<html lang="en">/);
  assert.match(html, /mailto:admin@energy-control\.it/);
  assert.match(html, /not end-to-end encrypted/);
  assert.match(html, /Email subscription/);
  assert.match(html, /not currently offered/);
  assert.match(html, /No product advisories published yet/);
  assert.match(html, /does not mean.*free of vulnerabilities/);
  assert.match(html, /privacy statement/);
  assert.match(html, /assets\/en-co-logo\.png/);
  assert.match(html, /Handwerkerzone West 3/);
  assert.match(html, /I-39040 Ratschings\/Gasteig, Italy/);
  assert.match(html, /tel:\+390472738200/);
  assert.match(html, /F \+39 0472 738249/);
  assert.match(html, /VAT\/Tax No\. IT00765680210/);
  assert.match(html, /mailto:en-co@energy-control\.it/);
  assert.match(html, /aria-label="Footer navigation"/);
  assert.doesNotMatch(html, /Support and scope|This describes the intended handling process/);
  assert.match(html, /<h1>Vision One Product Security<\/h1>/);
  assert.match(html, /EN-CO OHG provides security information for Vision One to support the assessment and management of product-related risks/);
  assert.match(html, /a confidential channel for reporting suspected vulnerabilities/);
  const footerBrand = html.match(/<div class="footer-brand">([\s\S]*?)<\/div>/)?.[1];
  assert.ok(footerBrand);
  assert.doesNotMatch(footerBrand, /Vision One Product Security/);
  assert.match(footerBrand, /assets\/en-co-logo\.png/);
  assert.match(footerBrand, /Company website/);
  assert.match(html, /<h2>Advisory notifications<\/h2>/);
  assert.match(html, /<h2>Vulnerability disclosure process<\/h2>/);
  assert.match(html, /<h2>Software updates<\/h2>/);
  assert.doesNotMatch(html, /Clear actions|Assess &amp; act|Stay informed|class="shield"|Public information · No account required|No GitHub account is required/);
  assert.match(archive, /Security advisory archive/);
  assert.doesNotMatch(html, /<script\b|<iframe\b|<form\b/);
  assert.match(html, /rel="icon" type="image\/svg\+xml"/);
  assert.match(html, /<img src="[^"]*\/assets\/vision-one-logo\.svg"/);
  const stylesheet = html.match(/site\.[a-f0-9]{12}\.css/)?.[0];
  assert.ok(stylesheet, 'The stylesheet must use a content-versioned filename');
  for (const asset of [stylesheet, 'assets/vision-one-logo.svg', 'assets/en-co-logo.png', 'advisories.atom', 'sitemap.xml', 'robots.txt', '.nojekyll']) {
    await access(path.join(output, asset));
  }
  for (const page of [html, archive]) {
    for (const [, href] of page.matchAll(/href="([^"]+)"/g)) {
      const link = new URL(href, config.baseUrl);
      if (!link.href.startsWith(config.baseUrl)) continue;
      const relative = link.pathname.slice(new URL(config.baseUrl).pathname.length);
      await access(path.join(output, relative.endsWith('/') || !relative ? `${relative}index.html` : relative));
      if (link.hash) {
        const linkedPage = await readFile(path.join(output, relative.endsWith('/') || !relative ? `${relative}index.html` : relative), 'utf8');
        assert.ok(linkedPage.includes(`id="${link.hash.slice(1)}"`), `Missing anchor ${link.hash}`);
      }
    }
  }
});

test('CSS content changes invalidate cached stylesheets consistently across all pages', async (t) => {
  const first = await fixtureSite(t, [example()]);
  const repeated = await fixtureSite(t, [example()]);
  const changed = await fixtureSite(t, [example()], '\n/* New layout revision */\n');
  const stylesheetIn = async (output, relative = 'index.html') => {
    const html = await readFile(path.join(output, relative), 'utf8');
    return html.match(/site\.[a-f0-9]{12}\.css/)?.[0];
  };
  const originalName = await stylesheetIn(first);
  assert.ok(originalName);
  assert.equal(await stylesheetIn(repeated), originalName);
  const changedName = await stylesheetIn(changed);
  assert.ok(changedName);
  assert.notEqual(changedName, originalName);
  for (const relative of ['index.html', 'advisories/index.html', 'advisories/VO-SA-2026-001/index.html', 'security-status/index.html', 'deployment/index.html']) {
    assert.equal(await stylesheetIn(changed, relative), changedName);
  }
  assert.match(await readFile(path.join(changed, changedName), 'utf8'), /New layout revision/);
});

test('the SMTP notice records mandatory TLS remediation without inventing a CVE or score', async (t) => {
  const output = await mkdtemp(path.join(os.tmpdir(), 'vision-one-smtp-notice-'));
  t.after(() => rm(output, { recursive: true, force: true }));
  const { advisories } = await buildSite({ output });
  const notice = advisories.find((advisory) => advisory.id === 'VO-SA-2026-002');
  assert.ok(notice);
  assert.equal(notice.severity, 'not-rated');
  assert.equal(notice.cvss, undefined);
  assert.equal(notice.status, 'resolved');
  assert.deepEqual(notice.cves, []);
  assert.deepEqual(notice.reviewedVersions, ['27.2.0', '27.2.1', '27.2.2', '27.2.3', '27.2.4', '27.2.5', '27.3.0-beta.4', '27.3.0-beta.5', '27.3.0-rc.1', '27.3.0-rc.2', '27.3.0-rc.3', '27.3.0-rc.4', '27.3.0-rc.5', '27.3.0-rc.6', '27.3.0-rc.7']);
  assert.deepEqual(notice.affected[0].fixedVersions, ['27.2.5', '27.3.0-beta.4 (published signed prerelease)', '27.3.0-beta.5 (published signed prerelease)', '27.3.0-rc.1 (published signed release candidate)', '27.3.0-rc.2 (published signed release candidate)', '27.3.0-rc.3 (published signed release candidate)', '27.3.0-rc.4 (published signed release candidate)', '27.3.0-rc.5 (published signed release candidate)', '27.3.0-rc.6 (published signed release candidate)', '27.3.0-rc.7 (published signed release candidate)']);
  assert.equal(notice.published, '2026-10-20T13:23:33Z');
  const detail = await readFile(path.join(output, 'advisories/VO-SA-2026-002/index.html'), 'utf8');
  assert.match(detail, /Not rated/);
  assert.match(detail, /requireTLS=true/);
  assert.match(detail, /tls.rejectUnauthorized=true/);
  assert.match(detail, /lacking the explicit-choice marker/);
  assert.match(detail, /no disable-verification UI switch/);
  assert.match(detail, /global technical-diagnostics setting, not a one-off test address/);
  assert.match(detail, /restore the intended configuration/);
  assert.match(detail, /not verification of customer relays/);
  const feed = await readFile(path.join(output, 'advisories.atom'), 'utf8');
  assert.match(feed, /VO-SA-2026-002/);
  assert.match(feed, /term="not-rated" label="Not rated"/);
});

test('security status separates the dated npm snapshot, open notices and build-tool scope', async (t) => {
  const output = await mkdtemp(path.join(os.tmpdir(), 'vision-one-security-status-'));
  t.after(() => rm(output, { recursive: true, force: true }));
  const { review } = await buildSite({ output });
  const page = await readFile(path.join(output, 'security-status/index.html'), 'utf8');
  assert.match(page, /<h1>Security status<\/h1>/);
  assert.ok(page.includes(`datetime="${review.reviewedAt}"`));
  assert.ok(page.includes(escape(review.productVersion)));
  assert.match(page, /VO-SA-2026-001/);
  assert.match(page, /VO-SA-2026-002/);
  assert.match(page, /GHSA-jr5w-w6x2-84p9/);
  assert.match(page, /zero production-only application npm audit therefore does not establish that the installer is unaffected/);
  assert.match(page, /VO-SA-2026-006/);
  assert.match(page, /not a live vulnerability monitor/);
  assert.match(page, /not a comprehensive code audit/);
  assert.match(page, /native libraries/);
  assert.equal(review.checks.find((check) => check.component === 'Electron binary and build tooling').entries, 13);
  assert.equal(review.checks.find((check) => check.component === 'Client').entries, 1);
  assert.equal(review.checks.find((check) => check.component === 'Server').entries, 0);
  assert.match(page, /not 16 product CVEs/);
  assert.match(page, /not that every older installation is updated/);
  assert.match(page, /VO-SA-2026-003/);
  assert.match(page, /VO-SA-2026-004/);
  assert.match(page, /stable 27\.2\.5 retains node-forge 1\.4\.2 and is not fixed/);
  assert.match(page, /A release candidate is not stable production sign-off/);
  assert.doesNotMatch(page, /The three notices in this archive|The 2026-11-10 audit reports/);
  for (const check of review.checks) {
    assert.ok(page.includes(escape(check.scope)));
    assert.ok(page.includes(escape(check.assessment)));
  }
  const emptyStatusOutput = await fixtureSite(t, []);
  const emptyStatus = await readFile(path.join(emptyStatusOutput, 'security-status/index.html'), 'utf8');
  assert.match(emptyStatus, /No open or mitigated notices are listed/);
  assert.doesNotMatch(emptyStatus, /No product advisories published yet/);
});

test('deployment guidance and every generated page use working internal links', async (t) => {
  const output = await mkdtemp(path.join(os.tmpdir(), 'vision-one-deployment-guidance-'));
  t.after(() => rm(output, { recursive: true, force: true }));
  const { advisories } = await buildSite({ output });
  const deployment = await readFile(path.join(output, 'deployment/index.html'), 'utf8');
  assert.match(deployment, /<h1>Secure deployment guidance<\/h1>/);
  assert.match(deployment, /selected operating data are intentionally readable without login/);
  assert.match(deployment, /Vision One Operators/);
  assert.match(deployment, /27\.2\.5 requires TLS and certificate verification/);
  assert.match(deployment, /does not itself verify the downloaded file/);
  assert.match(deployment, /databases and WALs/);
  const pages = ['index.html', 'advisories/index.html', 'security-status/index.html', 'deployment/index.html', ...advisories.map((advisory) => `advisories/${advisory.id}/index.html`)];
  for (const relative of pages) {
    const html = await readFile(path.join(output, relative), 'utf8');
    for (const [, href] of html.matchAll(/href="([^"]+)"/g)) {
      const link = new URL(href, new URL(relative, config.baseUrl));
      if (!link.href.startsWith(config.baseUrl)) continue;
      const file = link.pathname.slice(new URL(config.baseUrl).pathname.length);
      const target = path.join(output, !file || file.endsWith('/') ? `${file}index.html` : file);
      await access(target);
      if (link.hash) assert.ok((await readFile(target, 'utf8')).includes(`id="${link.hash.slice(1)}"`));
    }
  }
  const sitemap = await readFile(path.join(output, 'sitemap.xml'), 'utf8');
  assert.match(sitemap, /security-status\//);
  assert.match(sitemap, /deployment\//);
});

test('status badges preserve readable labels and share tones across tables and detail pages', async (t) => {
  const cases = [
    ['resolved', 'critical', 'resolved'], ['resolved', 'not-rated', 'resolved'],
    ['mitigated', 'high', 'mitigated'], ['open', 'critical', 'danger'],
    ['open', 'high', 'danger'], ['open', 'medium', 'warning'],
    ['open', 'low', 'warning'], ['open', 'informational', 'neutral'],
    ['open', 'not-rated', 'neutral'],
    ['withdrawn', 'high', 'withdrawn'],
  ];
  const advisories = cases.map(([status, severity], index) => ({
    ...example(), id: `VO-SA-2026-${String(index + 1).padStart(3, '0')}`, status, severity,
  }));
  const output = await fixtureSite(t, advisories);
  const archive = await readFile(path.join(output, 'advisories/index.html'), 'utf8');
  for (const [index, [status, severity, tone]] of cases.entries()) {
    assert.ok(archive.includes(`<span class="status-badge ${tone}">${status}</span>`));
    const detail = await readFile(path.join(output, `advisories/${advisories[index].id}/index.html`), 'utf8');
    assert.ok(detail.includes(`<span class="status-badge ${tone}">Status: ${status}</span>`));
    const severityClass = `severity ${severity}${['resolved', 'withdrawn'].includes(status) ? ` ${status}` : ''}`;
    const label = severity === 'not-rated' ? 'Not rated' : severity;
    for (const page of [archive, detail]) assert.ok(page.includes(`<span class="${severityClass}">${label}</span>`));
  }
  for (const relative of ['index.html', 'security-status/index.html']) {
    assert.match(await readFile(path.join(output, relative), 'utf8'), /class="status-badge /);
  }
  const stylesheet = archive.match(/site\.[a-f0-9]{12}\.css/)?.[0];
  const css = await readFile(path.join(output, stylesheet), 'utf8');
  assert.match(css, /\.severity\.resolved\s*\{\s*background:\s*#d9f3e4;\s*color:\s*#14532d;/);
  assert.ok(css.indexOf('.severity.resolved') > css.indexOf('.severity.high'));
  assert.match(css, /\.severity\.withdrawn\s*\{\s*background:\s*#edf1f4;\s*color:\s*#374956;/);
  assert.ok(css.indexOf('.severity.withdrawn') > css.indexOf('.severity.high'));
});

test('assessed entries generate escaped detail pages and consistent archive/feed ordering', async (t) => {
  const first = example();
  const newest = { ...example(), id: 'VO-SA-2026-002', updated: '2026-10-21T11:00:00Z' };
  const output = await fixtureSite(t, [first, newest]);
  const detail = await readFile(path.join(output, 'advisories/VO-SA-2026-001/index.html'), 'utf8');
  assert.match(detail, /&lt;unsafe&gt; &amp; &quot;quoted&quot;/);
  assert.doesNotMatch(detail, /<unsafe>/);
  assert.match(detail, /Example range only/);
  assert.match(detail, /test-fixed/);
  assert.match(detail, /Test remediation/);
  assert.match(detail, /No CVE identifier is listed/);
  const archive = await readFile(path.join(output, 'advisories/index.html'), 'utf8');
  const feed = await readFile(path.join(output, 'advisories.atom'), 'utf8');
  for (const document of [archive, feed]) {
    assert.ok(document.indexOf(newest.id) < document.indexOf(first.id));
  }
});

test('severity badges omit upstream suffix while CVSS context and feed retain the rating source', async (t) => {
  const advisory = { ...example(), severitySource: 'upstream', cvss: 8.7, assessment: ['Scope <unsafe> & limitations'] };
  const output = await fixtureSite(t, [advisory]);
  const detail = await readFile(path.join(output, `advisories/${advisory.id}/index.html`), 'utf8');
  const home = await readFile(path.join(output, 'index.html'), 'utf8');
  const archive = await readFile(path.join(output, 'advisories/index.html'), 'utf8');
  const feed = await readFile(path.join(output, 'advisories.atom'), 'utf8');
  for (const page of [detail, home, archive]) {
    assert.match(page, /<span class="severity high resolved">high<\/span>/);
    assert.doesNotMatch(page, /high \(upstream\)/);
  }
  assert.match(detail, /Upstream CVSS score: 8.7/);
  assert.match(detail, /Product applicability assessment/);
  assert.match(detail, /Scope &lt;unsafe&gt; &amp; limitations/);
  assert.doesNotMatch(detail, /<unsafe>/);
  assert.match(feed, /label="high \(upstream\)"/);
});

test('reviewed version summaries are escaped and displayed below the linked title', async (t) => {
  const output = await fixtureSite(t, [{ ...example(), reviewedVersions: ['27.2.1', '<reviewed>'] }]);
  for (const relative of ['index.html', 'advisories/index.html']) {
    const html = await readFile(path.join(output, relative), 'utf8');
    assert.match(html, /<\/a><p class="advisory-versions"><strong>Reviewed versions:<\/strong> 27\.2\.1 · &lt;reviewed&gt;<\/p>/);
    assert.doesNotMatch(html, /<reviewed>/);
  }
});

test('Node2Shell distinguishes corrected packaged runtime from externally managed Node', async (t) => {
  const output = await mkdtemp(path.join(os.tmpdir(), 'vision-one-node2shell-'));
  t.after(() => rm(output, { recursive: true, force: true }));
  const { advisories } = await buildSite({ output });
  const notice = advisories.find((advisory) => advisory.id === 'VO-SA-2026-003');
  assert.equal(notice.status, 'resolved');
  assert.equal(notice.severitySource, 'upstream');
  assert.deepEqual(notice.cves, ['CVE-2026-111497']);
  assert.deepEqual(notice.reviewedVersions, ['27.2.4', '27.2.5', '27.3.0-beta.4', '27.3.0-beta.5', '27.3.0-rc.1', '27.3.0-rc.2', '27.3.0-rc.3', '27.3.0-rc.4', '27.3.0-rc.5', '27.3.0-rc.6', '27.3.0-rc.7']);
  assert.match(notice.affected[0].fixedVersions[0], /27\.2\.5/);
  const detail = await readFile(path.join(output, 'advisories/VO-SA-2026-003/index.html'), 'utf8');
  for (const text of ['24.22.1', '24.22.2', '22.23.4', '26.12.1', '26.13.1', '44.10.1', 'Chromium V8 15.2', 'standalone Node 24 is blocked', 'BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH', 'before many route-specific authorization checks', 'before runtime import', 'Older installers']) {
    assert.ok(detail.includes(text), `Missing runtime qualification: ${text}`);
  }
  const feed = await readFile(path.join(output, 'advisories.atom'), 'utf8');
  assert.match(feed, /VO-SA-2026-003/);
});

test('additional Forge findings distinguish the published beta fix from the stable baseline', async (t) => {
  const output = await mkdtemp(path.join(os.tmpdir(), 'vision-one-forge-143-'));
  t.after(() => rm(output, { recursive: true, force: true }));
  const { advisories, review } = await buildSite({ output });
  const notice = advisories.find((advisory) => advisory.id === 'VO-SA-2026-004');
  assert.equal(notice.severitySource, 'upstream');
  assert.equal(notice.cvss, undefined);
  assert.deepEqual(notice.reviewedVersions, ['27.2.5', '27.3.0-beta.4', '27.3.0-beta.5', '27.3.0-rc.1', '27.3.0-rc.2', '27.3.0-rc.3', '27.3.0-rc.4', '27.3.0-rc.5', '27.3.0-rc.6', '27.3.0-rc.7', '27.3.0']);
  assert.deepEqual(notice.affected[0].fixedVersions, ['27.3.0-beta.5 (published signed prerelease; node-forge 1.4.3)', '27.3.0-rc.1 (published signed release candidate; node-forge 1.4.3)', '27.3.0-rc.2 (published signed release candidate; node-forge 1.4.3)', '27.3.0-rc.3 (published signed release candidate; node-forge 1.4.3)', '27.3.0-rc.4 (published signed release candidate; node-forge 1.4.3)', '27.3.0-rc.5 (published signed release candidate; node-forge 1.4.3)', '27.3.0-rc.6 (published signed release candidate; node-forge 1.4.3)', '27.3.0-rc.7 (published signed release candidate; node-forge 1.4.3)', '27.3.0 (published signed stable release; node-forge 1.4.3)']);
  assert.match(notice.remediation, /Install signed stable 27\.3\.0/);
  assert.match(notice.summary, /remotely exploitable Vision One path has not been established/);
  assert.match(review.checks.find(check => check.component === 'PKI').assessment, /27\.2\.5 retains 1\.4\.2/);
  const detail = await readFile(path.join(output, 'advisories/VO-SA-2026-004/index.html'), 'utf8');
  for (const text of ['GHSA-3cc4-3294-vgjf', 'GHSA-6889-vf6x-f3g5', 'GHSA-w4xr-hqv8-ch44', 'GHSA-6cv4-p8m7-4r25', 'GHSA-j8rw-jp99-435v', 'CVE-2026-125335', 'published signed stable release', '42992655669']) {
    assert.ok(detail.includes(text), `Missing scope/reference: ${text}`);
  }
  const feed = await readFile(path.join(output, 'advisories.atom'), 'utf8');
  assert.match(feed, /VO-SA-2026-004/);
  const revisions = advisories.map((advisory) => advisory.updated);
  assert.deepEqual([...feed.matchAll(/<updated>([^<]+)<\/updated>/g)].map((match) => match[1]).sort(),
    [revisions.toSorted().at(-1), ...revisions].sort());
});

test('November runtime notice distinguishes published RC qualification from product exploitability', async (t) => {
  const output = await mkdtemp(path.join(os.tmpdir(), 'vision-one-november-runtime-'));
  t.after(() => rm(output, { recursive: true, force: true }));
  const { advisories, review } = await buildSite({ output });
  const notice = advisories.find((advisory) => advisory.id === 'VO-SA-2026-005');
  assert.equal(notice.status, 'resolved');
  assert.equal(notice.severity, 'not-rated');
  assert.deepEqual(notice.cves, []);
  assert.deepEqual(notice.reviewedVersions, ['27.3.0-rc.2', '27.3.0-rc.3', '27.3.0-rc.4', '27.3.0-rc.5', '27.3.0-rc.6', '27.3.0-rc.7', '27.3.0']);
  assert.match(notice.affected[0].fixedVersions[0], /27\.3\.0-rc\.3/);
  assert.match(notice.remediation, /Update external Node/);
  assert.match(review.productVersion, /^27\.3\.1 \(published signed stable release/);
  assert.match(notice.affected[0].fixedVersions.at(-1), /^27\.3\.0 \(published signed stable release/);
  const detail = await readFile(path.join(output, 'advisories/VO-SA-2026-005/index.html'), 'utf8');
  for (const text of ['43910712013', '45.3.3', '24.22.3', '8.23.0', '60-pending-reply', 'not a combined product CVSS', 'published signed stable release', 'No destructive native-trigger', '26.13.1']) {
    assert.ok(detail.includes(text), `Missing November qualification: ${text}`);
  }
  const feed = await readFile(path.join(output, 'advisories.atom'), 'utf8');
  assert.match(feed, /VO-SA-2026-005/);
});

test('the node-forge revision records the published fix and retains historical evidence', async (t) => {
  const output = await mkdtemp(path.join(os.tmpdir(), 'vision-one-security-notice-'));
  t.after(() => rm(output, { recursive: true, force: true }));
  const { advisories } = await buildSite({ output });
  const notice = advisories.find((advisory) => advisory.id === 'VO-SA-2026-001');
  assert.ok(notice);
  assert.equal(notice.status, 'resolved');
  assert.equal(notice.severitySource, 'upstream');
  assert.deepEqual(notice.reviewedVersions, ['27.2.0', '27.2.1', '27.2.2', '27.2.3', '27.2.4', '27.3.0-beta.4', '27.3.0-beta.5', '27.3.0-rc.1', '27.3.0-rc.2', '27.3.0-rc.3', '27.3.0-rc.4', '27.3.0-rc.5', '27.3.0-rc.6', '27.3.0-rc.7']);
  assert.deepEqual(notice.cves, ['CVE-2026-85393']);
  assert.deepEqual(notice.affected[0].fixedVersions, ['27.2.4', '27.3.0-beta.4 (published signed prerelease)', '27.3.0-beta.5 (published signed prerelease; node-forge 1.4.3)', '27.3.0-rc.1 (published signed release candidate; node-forge 1.4.3)', '27.3.0-rc.2 (published signed release candidate; node-forge 1.4.3)', '27.3.0-rc.3 (published signed release candidate; node-forge 1.4.3)', '27.3.0-rc.4 (published signed release candidate; node-forge 1.4.3)', '27.3.0-rc.5 (published signed release candidate; node-forge 1.4.3)', '27.3.0-rc.6 (published signed release candidate; node-forge 1.4.3)', '27.3.0-rc.7 (published signed release candidate; node-forge 1.4.3)']);
  assert.match(notice.affected[0].versions, /27\.2\.3 release-preparation lockfile/);
  assert.match(notice.summary, /Remote exploitability.*has not been established/);
  assert.match(notice.impact, /not a Vision One-specific/);
  const detail = await readFile(path.join(output, 'advisories/VO-SA-2026-001/index.html'), 'utf8');
  assert.equal(notice.published, '2026-10-20T11:38:04Z');
  assert.match(detail, /Source discrepancy/);
  assert.match(detail, /Status: resolved/);
  assert.match(detail, /No Vision One-specific CVSS score is assigned/);
  assert.match(detail, /csr.verify\(\)/);
  assert.match(detail, /literal-import scan/);
  assert.match(detail, /not a general security guarantee/);
  assert.match(detail, /aria-label="On this advisory"/);
  const sections = ['summary', 'product-status', 'technical-assessment', 'recommended-actions', 'references'];
  let previous = -1;
  for (const section of sections) {
    assert.ok(detail.includes(`href="#${section}"`));
    const position = detail.indexOf(`<section id="${section}">`);
    assert.ok(position > previous, `Missing or unordered section ${section}`);
    previous = position;
  }
  for (const paragraph of [notice.summary, notice.impact, notice.remediation, ...notice.assessment, ...notice.workarounds]) {
    assert.ok(detail.includes(escape(paragraph)), 'The presentation must retain the published technical assessment');
  }
  const feed = await readFile(path.join(output, 'advisories.atom'), 'utf8');
  assert.equal((feed.match(/<entry>/g) ?? []).length, advisories.length);
  assert.match(feed, /VO-SA-2026-001/);
  assert.doesNotMatch(detail, /No product advisories published yet/);
  const archive = await readFile(path.join(output, 'advisories/index.html'), 'utf8');
  assert.match(archive, /Versions:<\/strong> Reviewed affected: 27\.2\.0–27\.2\.3 · Fixed from 27\.2\.4\./);
});

test('the withdrawn picomatch notice retains history without claiming a package or product fix', async (t) => {
  const output = await mkdtemp(path.join(os.tmpdir(), 'vision-one-picomatch-notice-'));
  t.after(() => rm(output, { recursive: true, force: true }));
  const { advisories, review } = await buildSite({ output });
  const notice = advisories.find((advisory) => advisory.id === 'VO-SA-2026-006');
  assert.equal(notice.status, 'withdrawn');
  assert.equal(notice.severitySource, 'upstream');
  assert.equal(notice.cvss, 7.5);
  assert.deepEqual(notice.cves, ['CVE-2026-112366']);
  assert.deepEqual(notice.affected[0].fixedVersions, []);
  assert.deepEqual(notice.reviewedVersions, ['27.3.0-rc.4', '27.3.0-rc.5', '27.3.0-rc.6', '27.3.0-rc.7', '27.3.0-rc.9']);
  assert.match(notice.summary, /not resolved by a package or Vision One patch/);
  assert.match(notice.summary, /15:38:56Z/);
  assert.equal(notice.published, '2026-11-17T20:23:04Z');
  assert.equal(notice.versionSummary, 'Upstream advisory withdrawn · No product fix required by this notice.');
  const archive = await readFile(path.join(output, 'advisories/index.html'), 'utf8');
  assert.ok(archive.includes(escape(notice.versionSummary)));
  assert.match(archive, /<span class="severity high withdrawn">high<\/span>/);
  assert.doesNotMatch(archive, /27\.3\.0-rc\.4 · 27\.3\.0-rc\.5 · 27\.3\.0-rc\.6 · 27\.3\.0-rc\.7/);
  const detail = await readFile(path.join(output, 'advisories/VO-SA-2026-006/index.html'), 'utf8');
  for (const text of ['Upstream CVSS', '4.0.7', 'No upstream patch', '44165315268', 'not a Vision One-specific', 'Production', 'CVE-2026-112366', 'Status: withdrawn', 'not a current confirmed vulnerable range']) {
    assert.ok(detail.toLowerCase().includes(text.toLowerCase()), `Missing assessed toolchain boundary: ${text}`);
  }
  const page = await readFile(path.join(output, 'security-status/index.html'), 'utf8');
  assert.match(page, /1 open or mitigated notice in this archive/);
  assert.match(page, /Withdrawal is not a package patch or a product fix/);
  assert.match(page, /local and Windows workflow 49474848999 release checks passed/);
  assert.match(page, /27\.4\.0-beta\.4.*Windows workflow 50264283039 release checks passed/);
  assert.match(review.productVersion, /published signed stable release/);
  const feed = await readFile(path.join(output, 'advisories.atom'), 'utf8');
  assert.match(feed, /VO-SA-2026-006/);
  assert.equal((feed.match(/<entry>/g) ?? []).length, advisories.length);
});

test('compact version summaries replace review lists without losing historical evidence', async (t) => {
  const advisory = { ...example(), reviewedVersions: ['old-baseline', 'later-reviewed-baseline'],
    versionSummary: 'Affected: <old> · Fixed from 27.2.4 & later supported releases.' };
  const output = await fixtureSite(t, [advisory]);
  for (const relative of ['index.html', 'advisories/index.html']) {
    const html = await readFile(path.join(output, relative), 'utf8');
    assert.ok(html.includes(`<strong>Versions:</strong> ${escape(advisory.versionSummary)}`));
    assert.doesNotMatch(html, /old-baseline|later-reviewed-baseline|<old>/);
  }
  const detail = await readFile(path.join(output, `advisories/${advisory.id}/index.html`), 'utf8');
  assert.match(detail, /test-fixed/);
  const feed = await readFile(path.join(output, 'advisories.atom'), 'utf8');
  assert.ok(feed.includes(`<updated>${advisory.updated}</updated>`));
  for (const versionSummary of ['', ' ', 42, null, []]) {
    assert.throws(() => validate(config, [{ ...example(), versionSummary }]), /versionSummary/);
  }
});

test('resolved notice summaries retain fix-channel boundaries and do not manufacture new revisions', async (t) => {
  const output = await mkdtemp(path.join(os.tmpdir(), 'vision-one-compact-resolved-'));
  t.after(() => rm(output, { recursive: true, force: true }));
  const { advisories } = await buildSite({ output });
  const archive = await readFile(path.join(output, 'advisories/index.html'), 'utf8');
  const resolved = advisories.filter(entry => entry.status === 'resolved' && Number(entry.id.split('-').at(-1)) <= 5);
  assert.equal(resolved.length, 5);
  for (const notice of resolved) {
    assert.ok(notice.versionSummary);
    assert.ok(archive.includes(escape(notice.versionSummary)));
    assert.ok(notice.reviewedVersions.includes('27.3.0-rc.7'), 'retain historical review evidence');
    assert.equal(notice.updated, notice.reviewedVersions.includes('27.3.0') ? '2026-11-27T13:38:56Z' : '2026-11-18T16:33:36Z');
    assert.ok(!archive.includes(`<strong>Reviewed versions:</strong> ${notice.reviewedVersions.join(' · ')}`));
  }
  const byId = id => advisories.find(entry => entry.id === id);
  assert.match(byId('VO-SA-2026-001').versionSummary, /Fixed from 27\.2\.4/);
  assert.match(byId('VO-SA-2026-002').versionSummary, /Fixed from 27\.2\.5/);
  assert.match(byId('VO-SA-2026-003').versionSummary, /confirmed corrected.*27\.2\.4.*separately/);
  assert.match(byId('VO-SA-2026-004').versionSummary, /stable 27\.3\.0; 27\.2\.5 retains the affected dependency/);
  assert.match(byId('VO-SA-2026-005').versionSummary, /stable 27\.3\.0; external Node\.js/);
});

test('RC-7 historical publication evidence survives RC-9 review without rewriting older resolved notices', async (t) => {
  const output = await mkdtemp(path.join(os.tmpdir(), 'vision-one-rc7-review-'));
  t.after(() => rm(output, { recursive: true, force: true }));
  const { advisories, review } = await buildSite({ output });
  const originalNotices = advisories.filter((advisory) => Number(advisory.id.split('-').at(-1)) <= 6);
  assert.equal(originalNotices.length, 6);
  for (const advisory of originalNotices) {
    assert.ok(advisory.reviewedVersions.includes('27.3.0-rc.7'));
    if (!advisory.reviewedVersions.includes('27.3.0')) {
      assert.equal(advisory.updated, advisory.id === 'VO-SA-2026-006' ? '2026-11-23T16:12:00Z' : '2026-11-18T16:33:36Z');
    }
    assert.ok(advisory.assessment.some((paragraph) => paragraph.includes('44344735750')));
  }
  assert.match(review.productVersion, /^27\.3\.1 \(published signed stable release/);
  assert.match(review.checks.find((check) => check.component === 'PKI').assessment, /stable 27\.2\.5 retains 1\.4\.2 and remains unfixed/);
  const withdrawn = advisories.find((advisory) => advisory.status === 'withdrawn');
  assert.equal(withdrawn.id, 'VO-SA-2026-006');
  assert.deepEqual(withdrawn.affected[0].fixedVersions, []);
});

test('preserves historical findings and lists Beta 2 as the first OPC UA peer approval correction', async (t) => {
  const output = await mkdtemp(path.join(os.tmpdir(), 'vision-one-application-notices-'));
  t.after(() => rm(output, { recursive: true, force: true }));
  const { advisories, review } = await buildSite({ output });
  const feed = await readFile(path.join(output, 'advisories.atom'), 'utf8');
  const page = await readFile(path.join(output, 'security-status/index.html'), 'utf8');
  for (const id of ['VO-SA-2026-007', 'VO-SA-2026-008', 'VO-SA-2026-009']) {
    const notice = advisories.find((entry) => entry.id === id);
    assert.ok(notice);
    const corrected = id !== 'VO-SA-2026-008';
    assert.equal(notice.status, corrected ? 'resolved' : 'open');
    const rating = {
      'VO-SA-2026-007': ['high', 8.1, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N'],
      'VO-SA-2026-008': ['high', 7.4, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N'],
      'VO-SA-2026-009': ['medium', 6.5, 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N'],
    }[id];
    assert.equal(notice.severity, rating[0]);
    assert.equal(notice.cvss, rating[1]);
    assert.equal(notice.severitySource, 'product');
    assert.ok(notice.impact.includes(rating[2]));
    const metrics = Object.fromEntries(rating[2].split('/').slice(1).map(item => item.split(':')));
    const impact = 6.42 * (1 - (1 - 0.56) * (1 - 0.56));
    const exploitability = 8.22 * 0.85 * (metrics.AC === 'L' ? 0.77 : 0.44)
      * ({ N: 0.85, L: 0.62, H: 0.27 }[metrics.PR]) * 0.85;
    assert.equal(Math.ceil(Math.round((impact + exploitability) * 100000) / 10000) / 10, notice.cvss);
    assert.deepEqual(notice.cves, []);
    assert.deepEqual(notice.reviewedVersions, corrected
      ? ['27.3.0-rc.7', '27.3.0-rc.9', '27.3.0']
      : ['27.3.0-rc.7', '27.3.0-rc.9', '27.3.0-rc.10', '27.3.0-rc.11', '27.3.0', '27.3.1', '27.4.0-beta.1', '27.4.0-beta.2']);
    assert.ok(notice.affected.every((entry) => corrected
      ? entry.fixedVersions.length === 2 && entry.fixedVersions[0].startsWith('27.3.0-rc.9') && entry.fixedVersions[1].startsWith('27.3.0 (')
      : entry.fixedVersions.length === 1 && entry.fixedVersions[0] === '27.4.0-beta.2 (published signed prerelease)'));
    assert.equal(notice.published, '2026-11-18T20:21:11Z');
    assert.equal(notice.updated, corrected ? '2026-11-27T13:38:56Z' : '2026-12-15T06:13:19Z');
    assert.ok(feed.includes(id));
    const detail = await readFile(path.join(output, `advisories/${id}/index.html`), 'utf8');
    assert.match(detail, corrected ? /Status: resolved/ : /Status: open/);
    assert.match(detail, corrected ? /27\.3\.0-rc\.9 \(published signed prerelease/ : /27\.4\.0-beta\.2 \(published signed prerelease/);
    assert.ok(detail.includes(rating[2]));
    assert.ok(detail.includes(`CVSS score: ${notice.cvss}`));
  }
  const byId = (id) => advisories.find((entry) => entry.id === id);
  assert.match(byId('VO-SA-2026-007').assessment.join(' '), /Both security regressions.*failed/);
  assert.match(byId('VO-SA-2026-007').impact, /not a demonstrated anonymous password bypass/);
  assert.match(byId('VO-SA-2026-008').assessment.join(' '), /not a demonstrated network interception attack/);
  assert.match(byId('VO-SA-2026-009').assessment.join(' '), /not a newly executed end-to-end password-reset exploit test/);
  assert.match(byId('VO-SA-2026-009').impact, /does not preserve roles that have been removed/);
  assert.match(review.checks.find((check) => check.component === 'Server').assessment, /Beta 4.*zero entries/);
  assert.match(byId('VO-SA-2026-007').assessment[0], /45209207131/);
  assert.match(byId('VO-SA-2026-009').remediation, /not be described as comprehensive server-side per-session revocation/);
  assert.match(page, /1 open or mitigated notice/);
  assert.match(page, /VO-SA-2026-008/);
  assert.equal(review.reviewedAt, '2026-12-18T09:33:19Z');
  assert.match(review.productVersion, /^27\.3\.1 \(published signed stable release/);
  assert.ok(byId('VO-SA-2026-008').reviewedVersions.includes('27.3.0-rc.11'));
});
