import { test, expect } from './fixtures';

test('scans rendered links and redirect parameters before any link is clicked', async ({ context }) => {
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
  const page = await context.newPage();
  await page.goto('http://127.0.0.1:41731/suspicious');

  await page.evaluate(() => {
    const redirect = new URL('https://mail.example.test/redirect');
    redirect.searchParams.set(
      'url',
      'https://google-login.evil.test/signin?private=DO_NOT_STORE',
    );
    document.body.innerHTML =
      `<a href="${redirect.href}"><img src="/icon.png"></a>` +
      '<a href="https://known-phish.example/login">known indicator</a>' +
      '<a href="https://127.0.0.1:41731/hidden" hidden>hidden</a>';
  });

  const tabId = await worker.evaluate(async url =>
    (await chrome.tabs.query({})).find(tab => tab.url === url)?.id,
  page.url());
  expect(tabId).toBeDefined();

  await expect.poll(async () => worker.evaluate(async id =>
    (await chrome.storage.session.get(`link-scan:${id}:0`))[`link-scan:${id}:0`],
  tabId!)).toMatchObject({ scanned_count: 3, hidden_count: 1 });

  await worker.evaluate(async () => {
    const now = Date.now();
    await chrome.storage.local.set({
      'phishing-feed-status': {
        source: 'OpenPhish Community',
        updated_at: now,
        checked_at: now,
        rule_count: 1,
        excluded_count: 0,
        state: 'ACTIVE',
      },
    });
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [10_000],
      addRules: [{
        id: 10_000,
        priority: 1,
        action: { type: 'block' as chrome.declarativeNetRequest.RuleActionType },
        condition: {
          urlFilter: '|https://known-phish.example/login|',
          isUrlFilterCaseSensitive: true,
          resourceTypes: ['main_frame' as chrome.declarativeNetRequest.ResourceType],
        },
      }],
    });
  });
  const rescan = await worker.evaluate(async id =>
    chrome.tabs.sendMessage(id, { type: 'REQUEST_COLLECTION' }),
  tabId!);
  expect(rescan).toMatchObject({ ok: true });

  await expect.poll(async () => worker.evaluate(async id =>
    (await chrome.storage.session.get(`link-scan:${id}:0`))[`link-scan:${id}:0`],
  tabId!)).toMatchObject({
    scanned_count: 3,
    hidden_count: 1,
    complete: true,
    findings: expect.arrayContaining([
      expect.objectContaining({
        kind: 'image link',
        target_host: 'mail.example.test',
        redirect_host: 'google-login.evil.test',
        redirect_relation: 'CROSS_HOST',
        reasons: expect.arrayContaining(['CROSS_HOST_REDIRECT', 'POSSIBLE_BRAND_IMPERSONATION']),
      }),
      expect.objectContaining({
        target_host: 'known-phish.example',
        reputation: 'KNOWN_MALICIOUS',
        reasons: expect.arrayContaining(['KNOWN_MALICIOUS_INDICATOR']),
      }),
    ]),
  });

  const stored = await worker.evaluate(async id =>
    (await chrome.storage.session.get(`link-scan:${id}:0`))[`link-scan:${id}:0`],
  tabId!);
  expect(JSON.stringify(stored)).not.toContain('DO_NOT_STORE');
  expect(await worker.evaluate(async id => chrome.action.getBadgeText({ tabId: id }), tabId!))
    .toBe('RISK');

  await page.close();
});
