// @vitest-environment jsdom
import { expect, it, vi } from 'vitest';
import { analyzeLinkTarget } from '../../browser-extension/src/core/link-analysis';
import { scanPageLinks } from '../../browser-extension/src/content/link-scanner';
import { DynamicDOMObserver } from '../../browser-extension/src/content/observer';

it('distinguishes same-host and cross-host redirect destinations without fetching them', () => {
  const sameHost = analyzeLinkTarget(
    'https://mail.example.test/redirect?url=https%3A%2F%2Fmail.example.test%2Ffile.pdf',
    'https://mail.example.test/inbox',
  );
  const crossHost = analyzeLinkTarget(
    'https://mail.example.test/redirect?url=https%3A%2F%2Flogin.evil.test%2Fsignin',
    'https://mail.example.test/inbox',
  );

  expect(sameHost).toMatchObject({
    redirectTargetHost: 'mail.example.test',
    redirectRelation: 'SAME_HOST',
    reasons: ['SAME_HOST_REDIRECT'],
  });
  expect(crossHost).toMatchObject({
    redirectTargetHost: 'login.evil.test',
    redirectRelation: 'CROSS_HOST',
    reasons: ['CROSS_HOST_REDIRECT'],
  });
});

it('flags HTTPS downgrades and suspicious brand-like hostnames as clues, not verdicts', () => {
  expect(analyzeLinkTarget('http://files.example.test/a.pdf', 'https://mail.example.test/').reasons)
    .toContain('HTTPS_DOWNGRADE');
  expect(analyzeLinkTarget('https://google-login.evil.test/', 'https://mail.example.test/').reasons)
    .toContain('POSSIBLE_BRAND_IMPERSONATION');
});

it('does not mistake ordinary search query text for a redirect destination', () => {
  const analysis = analyzeLinkTarget(
    'https://google.example.test/search?q=capstone',
    'https://mail.example.test/',
  );
  expect(analysis.redirectRelation).toBeNull();
  expect(analysis.reasons).not.toContain('REDIRECT_DESTINATION_UNRESOLVED');
});

it('scans image, file, SVG, and hidden links without reading page text', () => {
  document.body.innerHTML = `
    <a href="/attachment.pdf"><img src="/icon.png"></a>
    <a href="https://hidden.example.test/" hidden>PRIVATE_MAIL_TEXT</a>
    <svg><a xlink:href="https://icon.example.test/"><path d="M0 0"></path></a></svg>
  `;

  const scan = scanPageLinks(document);

  expect(scan.scannedCount).toBe(3);
  expect(scan.hiddenCount).toBe(1);
  expect(scan.complete).toBe(true);
  expect(scan.links.map(link => link.kind)).toEqual([
    'image link',
    'link',
    'icon link',
  ]);
  expect(new URL(scan.links[0].href).pathname).toBe('/attachment.pdf');
  expect(scan.links[1].hidden).toBe(true);
  expect(JSON.stringify(scan)).not.toContain('PRIVATE_MAIL_TEXT');
});

it('re-scans when an existing link target changes', async () => {
  document.body.innerHTML = '<a href="https://first.example.test/">link</a>';
  const callback = vi.fn();
  const observer = new DynamicDOMObserver(callback, 0, document);
  observer.start();

  try {
    document.querySelector('a')!.setAttribute('href', 'https://second.example.test/');
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(callback).toHaveBeenCalled();
  } finally {
    observer.stop();
  }
});
