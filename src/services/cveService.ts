export interface Vulnerability {
  id: string;
  cveId: string;
  title: string;
  description: string;
  cvss: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  publishedAt: string;
  affected: string[];
  vendor: string;
  exploitedInWild: boolean;
  patchAvailable: boolean;
  source: 'KISA' | 'NVD' | 'CISA' | 'VENDOR';
  solution: string;
  references: string[];
}

export function formatToKst(isoString: string): string {
  try {
    const date = new Date(isoString);
    if (isNaN(date.getTime())) return isoString;
    const formatter = new Intl.DateTimeFormat('ko-KR', {
      timeZone: 'Asia/Seoul',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false
    });
    const parts = formatter.formatToParts(date);
    let year = '', month = '', day = '', hour = '', minute = '';
    for (const p of parts) {
      if (p.type === 'year') year = p.value;
      if (p.type === 'month') month = p.value;
      if (p.type === 'day') day = p.value;
      if (p.type === 'hour') hour = p.value;
      if (p.type === 'minute') minute = p.value;
    }
    if (year && month && day) {
      return `${year}-${month}-${day} ${hour || '00'}:${minute || '00'}`;
    }
    return date.toISOString().replace('T', ' ').slice(0, 16);
  } catch {
    return isoString;
  }
}

export function isWithinLast7Days(publishedAt: string): boolean {
  try {
    const datePart = publishedAt.split(' ')[0];
    if (!datePart) return false;
    const pubTime = new Date(`${datePart}T00:00:00.000Z`).getTime();
    const now = new Date();
    const nowDateOnly = new Date(now.toISOString().split('T')[0] + 'T23:59:59.999Z').getTime();
    const sevenDaysAgo = nowDateOnly - 7 * 24 * 60 * 60 * 1000;
    return pubTime >= sevenDaysAgo;
  } catch {
    return false;
  }
}



interface NvdCveItem {
  cve: {
    id: string;
    sourceIdentifier?: string;
    published?: string;
    lastModified?: string;
    vulnStatus?: string;
    descriptions?: Array<{ lang: string; value: string }>;
    metrics?: {
      cvssMetricV31?: Array<{ cvssData: { baseScore: number; baseSeverity: string } }>;
      cvssMetricV40?: Array<{ cvssData: { baseScore: number; baseSeverity: string } }>;
      cvssMetricV30?: Array<{ cvssData: { baseScore: number; baseSeverity: string } }>;
      cvssMetricV2?: Array<{ cvssData: { baseScore: number; baseSeverity: string } }>;
    };
    weaknesses?: Array<{ description: Array<{ lang: string; value: string }> }>;
    configurations?: Array<{
      nodes?: Array<{
        cpeMatch?: Array<{ criteria: string }>;
      }>;
    }>;
    references?: Array<{ url: string; source?: string }>;
    cisaExploitAdd?: string;
    cisaActionDue?: string;
    cisaRequiredAction?: string;
  };
}

function parseVendor(sourceIdentifier?: string, desc?: string, refs?: string[]): string {
  if (sourceIdentifier) {
    const src = sourceIdentifier.toLowerCase();
    if (src.includes('redhat')) return 'Red Hat';
    if (src.includes('wordfence')) return 'WordPress / Wordfence';
    if (src.includes('zyxel')) return 'Zyxel';
    if (src.includes('google') || src.includes('chrome')) return 'Google';
    if (src.includes('microsoft')) return 'Microsoft';
    if (src.includes('apple')) return 'Apple';
    if (src.includes('oracle')) return 'Oracle';
    if (src.includes('apache')) return 'Apache';
    if (src.includes('cisco')) return 'Cisco';
    if (src.includes('github')) return 'GitHub';
    if (src.includes('kisa') || src.includes('kr') || src.includes('krcert')) return 'KISA KrCERT';
  }

  if (refs && refs.length > 0) {
    try {
      const hostname = new URL(refs[0]).hostname.replace('www.', '');
      const parts = hostname.split('.');
      if (parts.length >= 2) {
        return parts[0].charAt(0).toUpperCase() + parts[0].slice(1);
      }
    } catch {
      // ignore
    }
  }

  if (desc) {
    const match = desc.match(/\b(in|of|for)\s+([A-Z][A-Za-z0-9-_]+(?:\s+[A-Z][A-Za-z0-9-_]+)?)/);
    if (match && match[2]) {
      return match[2].trim();
    }
  }

  return 'Global Vendor';
}

function parseAffected(desc: string, config?: NvdCveItem['cve']['configurations']): string[] {
  const affected: string[] = [];

  if (config && config.length > 0) {
    for (const node of config) {
      if (node.nodes) {
        for (const sub of node.nodes) {
          if (sub.cpeMatch) {
            for (const match of sub.cpeMatch.slice(0, 3)) {
              const parts = match.criteria.split(':');
              if (parts.length > 4) {
                const vendor = parts[3];
                const product = parts[4];
                const version = parts[5] && parts[5] !== '*' ? parts[5] : '';
                affected.push(`${vendor} ${product} ${version}`.trim());
              }
            }
          }
        }
      }
    }
  }

  if (affected.length === 0 && desc) {
    const versionMatch = desc.match(/(before\s+[\d.]+|version[s]?\s+[\d.~x]+|through\s+[\d.]+)/i);
    if (versionMatch) {
      affected.push(versionMatch[0]);
    } else {
      affected.push('상세 버전 보안 권고문 참조');
    }
  }

  return affected.length > 0 ? affected.slice(0, 3) : ['영향 버전 확인 중'];
}

function parseNvdItem(item: NvdCveItem): Vulnerability {
  const cve = item.cve;
  const descObj = cve.descriptions?.find((d) => d.lang === 'en') || cve.descriptions?.[0];
  const description = descObj?.value || '상세 취약점 설명이 제공되지 않았습니다.';

  // CVSS 점수 추출
  const cvssObj =
    cve.metrics?.cvssMetricV31?.[0]?.cvssData ||
    cve.metrics?.cvssMetricV40?.[0]?.cvssData ||
    cve.metrics?.cvssMetricV30?.[0]?.cvssData ||
    cve.metrics?.cvssMetricV2?.[0]?.cvssData;

  const cvss = cvssObj?.baseScore ? Number(cvssObj.baseScore.toFixed(1)) : 6.0;
  let severity: Vulnerability['severity'] = 'MEDIUM';
  if (cvss >= 9.0) severity = 'CRITICAL';
  else if (cvss >= 7.0) severity = 'HIGH';
  else if (cvss >= 4.0) severity = 'MEDIUM';
  else severity = 'LOW';

  // CWE 및 타이틀 추출
  const cwe = cve.weaknesses?.[0]?.description?.find((w) => w.value.startsWith('CWE-'))?.value;
  const firstSentence = description.split(/\.\s+/)[0]?.trim();
  let title = firstSentence;
  if (!title || title.length > 120) {
    title = (firstSentence ? firstSentence.slice(0, 100) : description.slice(0, 100)) + '...';
  }
  if (cwe && !title.includes(cwe)) {
    title = `[${cwe}] ${title}`;
  }

  // 등록 일자 (KST 기준 변환)
  const rawDate = cve.published || new Date().toISOString();
  const publishedAt = formatToKst(rawDate);

  // 악용 여부
  const exploitedInWild = Boolean(cve.cisaExploitAdd);

  // 참고 링크
  const references = cve.references?.map((r) => r.url).filter(Boolean) || [
    `https://nvd.nist.gov/vuln/detail/${cve.id}`
  ];

  // 출처 분류 (KISA, CISA, VENDOR, NVD)
  let source: Vulnerability['source'] = 'NVD';
  const srcLower = (cve.sourceIdentifier || '').toLowerCase();
  const descLower = description.toLowerCase();
  const hasKrRef = references.some((r) => r.includes('krcert.or.kr') || r.includes('boho.or.kr') || r.includes('.kr/'));

  if (cve.cisaExploitAdd) {
    source = 'CISA';
  } else if (
    srcLower.includes('kisa') ||
    srcLower.includes('krcert') ||
    srcLower.includes('.kr') ||
    descLower.includes('krcert') ||
    descLower.includes('kisa') ||
    hasKrRef
  ) {
    source = 'KISA';
  } else if (cve.sourceIdentifier?.includes('@')) {
    source = 'VENDOR';
  }

  // 벤더 및 영향 시스템
  const vendor = parseVendor(cve.sourceIdentifier, description, references);
  const affected = parseAffected(description, cve.configurations);

  // 조치 방안
  const solution =
    cve.cisaRequiredAction ||
    '해당 벤더사 및 공식 보안 기관(KISA/VulnCheck)의 최신 패치 버전을 확인하여 즉시 업데이트하십시오.';

  return {
    id: `vulncheck-${cve.id}`,
    cveId: cve.id,
    title,
    description,
    cvss,
    severity,
    publishedAt,
    affected,
    vendor,
    exploitedInWild,
    patchAvailable: true,
    source,
    solution,
    references: references.slice(0, 4)
  };
}

interface KisaAdvisory {
  nttId: string;
  title: string;
  link: string;
  pubDate: string;
  cveIds: string[];
  summary: string;
}

// KISA 보호나라 보안공지 -> 카드 데이터 (공지 1건 = 카드 1개)
function parseKisaAdvisory(adv: KisaAdvisory, byCve: Map<string, Vulnerability>): Vulnerability {
  const matched = adv.cveIds.map((id) => byCve.get(id)).filter((v): v is Vulnerability => Boolean(v));
  // CVSS는 KISA 공지에 없으므로, 피드에 있는 연관 CVE 중 최댓값을 사용 (없으면 0)
  const cvss = matched.length > 0 ? Math.max(...matched.map((v) => v.cvss)) : 0;
  let severity: Vulnerability['severity'] = 'MEDIUM';
  if (cvss >= 9.0) severity = 'CRITICAL';
  else if (cvss >= 7.0) severity = 'HIGH';
  else if (cvss > 0 && cvss < 4.0) severity = 'LOW';

  const cveLine = adv.cveIds.length > 0 ? `\n\n관련 CVE: ${adv.cveIds.join(', ')}` : '';
  return {
    id: `kisa-${adv.nttId}`,
    cveId: `KISA-${adv.nttId}`,
    title: adv.title,
    description: (adv.summary || adv.title) + cveLine,
    cvss,
    severity,
    publishedAt: formatToKst(`${adv.pubDate}T00:00:00+09:00`),
    affected: adv.cveIds.length > 0 ? adv.cveIds.slice(0, 3) : ['보안공지 원문 참조'],
    vendor: adv.title.split(/\s+/)[0] || 'KISA',
    exploitedInWild: matched.some((v) => v.exploitedInWild),
    patchAvailable: true,
    source: 'KISA',
    solution: 'KISA 보호나라 보안공지 원문의 영향 받는 제품 및 해결 방안을 확인하여 최신 버전으로 업데이트하십시오.',
    references: [adv.link]
  };
}

export interface FetchResult {
  vulnerabilities: Vulnerability[];
  isLive: boolean;
  lastUpdated: string;
  sourceType: 'API' | 'CACHE' | 'EMPTY';
  kisaCount: number;
  error?: string;
}

export async function fetchLiveVulnerabilities(forceRefresh = false): Promise<FetchResult> {
  const now = new Date();
  const currentTimeStr = new Intl.DateTimeFormat('ko-KR', {
    timeZone: 'Asia/Seoul',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false
  }).format(now);

  try {
    const jsonUrl = forceRefresh ? `./cves.json?t=${Date.now()}` : './cves.json';
    const res = await fetch(jsonUrl);
    if (res.ok) {
      const payload = await res.json();
      if (payload && Array.isArray(payload.vulnerabilities)) {
        const rawItems: NvdCveItem[] = payload.vulnerabilities;
        const nvdVulns = rawItems.map(parseNvdItem);
        const byCve = new Map(nvdVulns.map((v) => [v.cveId, v]));
        const kisaVulns = Array.isArray(payload.kisaAdvisories)
          ? (payload.kisaAdvisories as KisaAdvisory[]).map((a) => parseKisaAdvisory(a, byCve))
          : [];
        // 7일 필터는 출처별로 따로 적용: 한쪽이 비어도 그 출처의 전체 목록으로 대체
        const withinOrAll = (list: Vulnerability[]) => {
          const recent = list.filter((v) => isWithinLast7Days(v.publishedAt));
          return recent.length === 0 ? list : recent;
        };
        const finalVulns = [...withinOrAll(nvdVulns), ...withinOrAll(kisaVulns)];
        finalVulns.sort((a, b) => b.publishedAt.localeCompare(a.publishedAt));
        const kisaCount = finalVulns.filter((v) => v.source === 'KISA').length;

        return {
          vulnerabilities: finalVulns,
          isLive: true,
          lastUpdated: payload.lastUpdated || currentTimeStr,
          sourceType: 'API',
          kisaCount
        };
      }
    }
  } catch (err) {
    console.warn('Failed to fetch cves.json:', err);
  }

  return {
    vulnerabilities: [],
    isLive: false,
    lastUpdated: currentTimeStr,
    sourceType: 'EMPTY',
    kisaCount: 0,
    error: '사전 빌드된 CVE 피드를 불러오지 못했습니다.'
  };
}

// 특정 CVE ID 직접 검색 API (사전 빌드된 cves.json 기반 검색)
export async function searchCveById(cveId: string): Promise<Vulnerability | null> {
  const cleaned = cveId.trim().toUpperCase();
  if (!/^CVE-\d{4}-\d+$/i.test(cleaned)) {
    return null;
  }

  try {
    const res = await fetch('./cves.json');
    if (res.ok) {
      const payload = await res.json();
      if (payload && Array.isArray(payload.vulnerabilities)) {
        const found = payload.vulnerabilities.find((item: NvdCveItem) => item.cve?.id === cleaned);
        if (found) {
          return parseNvdItem(found);
        }
      }
    }
  } catch {
    // ignore
  }
  return null;
}
