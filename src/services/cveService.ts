export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export interface Product {
  vendor: string;
  product: string;
  versions: string[];
}

export interface Kev {
  dateAdded: string;
  dueDate: string;
  action: string;
  ransomware: boolean;
  cves?: string[];
}

export interface Vulnerability {
  kind: 'cve' | 'kisa';
  id: string;
  title: string;
  description: string;
  cvss: number | null;
  severity: Severity;
  publishedAt: string | null;
  products: Product[];
  tags: string[];
  relatedCves?: string[];
  kev: Kev | null;
  epss: number | null;
  references: string[];
}

export interface Feed {
  generatedAt: string;
  windowDays: number;
  status: { kev?: boolean; kisa?: boolean; epss?: boolean };
  stats: { published?: number; excludedLowRisk?: number };
  items: Vulnerability[];
}

export async function fetchFeed(): Promise<Feed> {
  const res = await fetch('./cves.json', { cache: 'no-cache' });
  if (!res.ok) throw new Error(`status ${res.status}`);
  const feed = await res.json();
  if (!Array.isArray(feed?.items)) throw new Error('unexpected feed format');
  return { ...feed, items: [...(feed.items as Vulnerability[])].sort(byPriority) };
}

const SEVERITY_RANK: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, UNKNOWN: 2, MEDIUM: 3, LOW: 4 };

// 조치 우선순위: 악용 확인 > KISA 공지 > 위험 등급 > EPSS > 최신순
function byPriority(a: Vulnerability, b: Vulnerability): number {
  return (
    Number(!a.kev) - Number(!b.kev) ||
    Number(a.kind !== 'kisa') - Number(b.kind !== 'kisa') ||
    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
    (b.epss ?? -1) - (a.epss ?? -1) ||
    (b.publishedAt ?? '').localeCompare(a.publishedAt ?? '')
  );
}

export function formatKst(iso: string | null, withTime = false): string {
  const date = new Date(iso ?? '');
  if (isNaN(date.getTime())) return '-';
  const text = new Date(date.getTime() + 9 * 60 * 60 * 1000).toISOString();
  return withTime ? `${text.slice(0, 10)} ${text.slice(11, 16)}` : text.slice(0, 10);
}

export const productLabel = (p: Product) => [p.vendor, p.product].filter(Boolean).join(' ');

const ALIASES: Record<string, string[]> = {
  'node.js': ['node.js', 'nodejs'],
  macos: ['macos', 'mac os'],
  go: ['golang'],
  'spring boot': ['spring boot', 'spring_boot', 'spring-boot']
};

const escapeRegExp = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// 관심 키워드는 제품 정보와 단어 단위로 비교한다. 제품 정보가 없으면 제목과 설명을 사용한다.
export function matchesWatchlist(v: Vulnerability, watchlist: string[]): boolean {
  if (watchlist.length === 0 || v.kind === 'kisa') return true;
  const names = [...v.products.map(productLabel), ...v.tags];
  const text = v.products.length > 0 ? names.join(' \n ') : `${v.title} \n ${v.description} \n ${names.join(' ')}`;
  return watchlist.some((keyword) => {
    // Apple iOS와 Cisco IOS를 구분
    const flags = keyword === 'iOS' ? '' : 'i';
    const words = ALIASES[keyword.toLowerCase()] ?? [keyword];
    return words.some((w) => new RegExp(`(?<![a-z0-9])${escapeRegExp(w)}(?![a-z0-9])`, flags).test(text));
  });
}
