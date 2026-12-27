import { queryAcrossOpenRoots } from './shadow-roots';

export interface PageLinkCandidate {
  href: string;
  index: number;
  kind: string;
  hidden: boolean;
}

export interface PageLinkScan {
  scannedCount: number;
  hiddenCount: number;
  complete: boolean;
  links: PageLinkCandidate[];
}

const MAX_LINKS_PER_FRAME = 5000;
const LINK_SELECTOR = 'a[href],a[xlink\\:href],area[href]';

function isHidden(element: Element): boolean {
  if (element.closest('[hidden],[aria-hidden="true"]')) return true;
  const view = element.ownerDocument.defaultView;
  if (!view) return false;
  const style = view.getComputedStyle(element);
  return style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0';
}

function describeLink(element: Element, href: string): string {
  if (element.querySelector('img')) return 'image link';
  if (element.querySelector('svg') || element.closest('svg')) return 'icon link';
  try {
    const path = new URL(href, element.ownerDocument.baseURI).pathname.toLowerCase();
    const match = path.match(/\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|webp|svg|zip|rar|7z)$/);
    if (match) return `file link (.${match[1]})`;
  } catch {
    return 'link';
  }
  return 'link';
}

export function scanPageLinks(doc: Document, maxLinks = MAX_LINKS_PER_FRAME): PageLinkScan {
  const elements = queryAcrossOpenRoots<Element>(doc, LINK_SELECTOR);
  const links: PageLinkCandidate[] = [];
  let hiddenCount = 0;
  let allTargetsWithinLimit = true;
  const limit = Math.max(0, maxLinks);

  elements.slice(0, limit).forEach((element, position) => {
    const href = element.getAttribute('href') ?? element.getAttribute('xlink:href');
    if (!href) return;
    if (href.length > 4096) {
      allTargetsWithinLimit = false;
      return;
    }

    let resolved: string;
    try {
      resolved = new URL(href, doc.baseURI).href;
    } catch {
      resolved = href;
    }
    if (resolved.length > 4096) {
      allTargetsWithinLimit = false;
      return;
    }

    const hidden = isHidden(element);
    if (hidden) hiddenCount++;

    if (links.length < limit) {
      links.push({
        href: resolved,
        index: position + 1,
        kind: describeLink(element, resolved),
        hidden,
      });
    }
  });

  return {
    scannedCount: links.length,
    hiddenCount,
    complete: elements.length <= limit && allTargetsWithinLimit,
    links,
  };
}
