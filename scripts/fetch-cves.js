import fs from 'fs';
import path from 'path';

const OUT_FILE = path.join(process.cwd(), 'public', 'cves.json');
const API_KEY = process.env.VULNCHECK_API_KEY;

const VULNCHECK_URL = 'https://api.vulncheck.com/rest/json/cves/2.0';
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://api.first.org/data/v1/epss';
const KISA_BASE = 'https://www.boho.or.kr';
const KISA_UA = 'Mozilla/5.0 (compatible; SecVigilBot/1.0)';

const DAY = 24 * 60 * 60 * 1000;
const MIN_SCORE = 7.0; // 이 점수 미만(MEDIUM 이하)은 수집하지 않는다
const WINDOW_OPTIONS = [3, 2, 1]; // CVE 수집 기간(일). 건수가 많으면 짧은 기간을 택한다
const MAX_ITEMS = 300;
const LOW_VOLUME_DAYS = 7; // KEV, KISA는 건수가 적어 7일 유지
const PAGE_SIZE = 500;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function fetchRetry(url, options = {}, tries = 4) {
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(url, { ...options, signal: AbortSignal.timeout(60_000) });
      if (res.ok) return res;
      if (attempt >= tries || (res.status !== 429 && res.status < 500)) {
        throw Object.assign(new Error(`status ${res.status}`), { final: true });
      }
    } catch (e) {
      if (e.final || attempt >= tries) throw e;
    }
    await sleep(3000 * attempt);
  }
}

const vulncheck = async (params) => {
  const res = await fetchRetry(`${VULNCHECK_URL}?${new URLSearchParams(params)}`, {
    headers: { Accept: 'application/json', apiKey: API_KEY }
  });
  return res.json();
};

// ---------------------------------------------------------------- CVE 변환

function pickScore(cve) {
  for (const key of ['cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30', 'cvssMetricV2']) {
    const list = cve.metrics?.[key];
    if (!list?.length) continue;
    const primary = list.filter((m) => m.type === 'Primary');
    const scores = (primary.length ? primary : list)
      .map((m) => m.cvssData?.baseScore)
      .filter((s) => typeof s === 'number');
    if (scores.length) return Math.max(...scores);
  }
  return null;
}

const severityOf = (score) =>
  score === null ? 'UNKNOWN' : score >= 9 ? 'CRITICAL' : score >= 7 ? 'HIGH' : score >= 4 ? 'MEDIUM' : 'LOW';

const clean = (v) => {
  const s = String(v ?? '').trim();
  return /^(|n\/a|unknown|unspecified|\*|-)$/i.test(s) ? '' : s;
};

function versionText(v) {
  const from = clean(v.version) === '0' ? '' : clean(v.version);
  if (v.lessThan) return clean(v.lessThan) ? `${from ? `${from} 이상 ` : ''}${v.lessThan} 미만` : from;
  if (v.lessThanOrEqual) {
    return clean(v.lessThanOrEqual) ? `${from ? `${from} 이상 ` : ''}${v.lessThanOrEqual} 이하` : from;
  }
  return from;
}

function parseProducts(cve) {
  const products = new Map();
  const add = (vendor, product, versions) => {
    if (!vendor && !product) return;
    const key = `${vendor}|${product}`.toLowerCase();
    const entry = products.get(key) || { vendor, product, versions: [] };
    entry.versions = [...new Set([...entry.versions, ...versions.filter(Boolean)])].slice(0, 4);
    products.set(key, entry);
  };

  // CNA가 제공한 영향 제품 정보
  for (const source of cve.affected || []) {
    for (const a of source.affectedData || []) {
      const all = a.versions || [];
      const affected = all.filter((v) => v.status === 'affected');
      if (affected.length === 0 && (a.defaultStatus === 'unaffected' || all.length > 0)) continue;
      add(clean(a.vendor), clean(a.product) || clean(a.packageName), affected.map(versionText));
    }
  }

  // 없으면 CPE 설정에서 추출
  if (products.size === 0) {
    const configs = cve.configurations?.length ? cve.configurations : cve.vcConfigurations || [];
    for (const config of configs) {
      for (const node of config.nodes || []) {
        for (const m of node.cpeMatch || []) {
          if (m.vulnerable === false) continue;
          const p = String(m.criteria || '').split(':');
          const version = m.versionEndExcluding
            ? `${m.versionEndExcluding} 미만`
            : m.versionEndIncluding
              ? `${m.versionEndIncluding} 이하`
              : clean(p[5]);
          const name = (s) => clean(s).replace(/\\/g, '').replace(/_/g, ' ');
          add(name(p[3]), name(p[4]), [version]);
        }
      }
    }
  }

  return [...products.values()].slice(0, 8);
}

function toItem(cve) {
  const description = (
    cve.descriptions?.find((d) => d.lang === 'en') || cve.descriptions?.[0]
  )?.value?.trim() || '';
  const first = description.split(/\.\s+|\n/)[0].trim();
  const products = parseProducts(cve);
  const score = pickScore(cve);
  return {
    kind: 'cve',
    id: cve.id,
    title: first.length > 120 ? `${first.slice(0, 117)}...` : first || cve.id,
    description: description.slice(0, 1500),
    cvss: score,
    severity: severityOf(score),
    publishedAt: cve.published ? new Date(`${cve.published.replace(/Z$/, '')}Z`).toISOString() : null,
    products,
    tags: /wordpress/i.test(description) ? ['WordPress'] : [],
    kev: null,
    epss: null,
    references: (cve.references || []).map((r) => r.url).filter((u) => /^https?:\/\//.test(u)).slice(0, 4)
  };
}

const isLowRisk = (score) => score !== null && score < MIN_SCORE;

// ---------------------------------------------------------------- 수집

async function fetchPublishedSince(start, end) {
  const all = [];
  let total = Infinity;
  while (all.length < total) {
    const json = await vulncheck(
      `pubStartDate=${encodeURIComponent(start.toISOString())}&pubEndDate=${encodeURIComponent(end.toISOString())}` +
        `&noRejected&startIndex=${all.length}&resultsPerPage=${PAGE_SIZE}`
    );
    total = Number(json.totalResults) || 0;
    const page = json.vulnerabilities || [];
    if (page.length === 0) break;
    all.push(...page);
  }
  // 일부만 받은 채로 배포하면 누락을 알 수 없으므로 실패 처리한다
  if (all.length < total) throw new Error(`Incomplete CVE download: ${all.length}/${total}`);
  return all.map((x) => x.cve).filter(Boolean);
}

async function lookupCves(ids) {
  const found = new Map();
  let failed = 0;
  for (const id of ids) {
    try {
      const json = await vulncheck({ cveId: id });
      const cve = json.vulnerabilities?.[0]?.cve;
      if (cve?.id === id) found.set(id, cve);
      else failed++;
    } catch {
      failed++;
    }
  }
  if (ids.length) console.log(`CVE lookup: ${found.size}/${ids.length} resolved, ${failed} unresolved.`);
  return found;
}

async function fetchKev() {
  const json = await (await fetchRetry(KEV_URL)).json();
  return new Map(
    json.vulnerabilities.map((k) => [
      k.cveID,
      {
        dateAdded: k.dateAdded,
        dueDate: k.dueDate,
        action: k.requiredAction,
        ransomware: k.knownRansomwareCampaignUse === 'Known',
        vendor: k.vendorProject,
        product: k.product,
        name: k.vulnerabilityName,
        description: k.shortDescription
      }
    ])
  );
}

const decode = (s) =>
  s
    .replace(/&nbsp;/g, ' ')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&');

const htmlToText = (html) =>
  decode(html.replace(/<br\s*\/?>/gi, '\n').replace(/<\/(p|tr|li|div)>/gi, '\n').replace(/<[^>]+>/g, ' '))
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s*/g, '\n')
    .trim();

const kstDate = (ms) => new Date(ms + 9 * 60 * 60 * 1000).toISOString().slice(0, 10);

// KISA 보호나라 보안공지 목록을 페이지 단위로 읽는다 (RSS는 최근 10건만 제공)
async function fetchKisa(now) {
  const cutoff = kstDate(now - LOW_VOLUME_DAYS * DAY);
  const headers = { 'User-Agent': KISA_UA };
  const notices = new Map();

  for (let page = 1; page <= 5; page++) {
    const url = `${KISA_BASE}/kr/bbs/list.do?menuNo=205020&bbsId=B0000133&pageIndex=${page}`;
    const html = await (await fetchRetry(url, { headers })).text();
    const rows = (html.match(/<tr>[\s\S]*?<\/tr>/g) || [])
      .map((row) => ({
        nttId: row.match(/nttId=(\d+)/)?.[1],
        title: htmlToText(row.match(/<a [^>]*>([\s\S]*?)<\/a>/)?.[1] || ''),
        date: row.match(/class="date">\s*([\d-]+)/)?.[1],
        pinned: /class="num">\s*공지/.test(row)
      }))
      .filter((r) => r.nttId && r.date);
    if (rows.length === 0) {
      if (page === 1) throw new Error('KISA list format not recognized');
      break;
    }
    for (const r of rows) if (r.date >= cutoff) notices.set(r.nttId, r);
    if (rows.some((r) => !r.pinned && r.date < cutoff)) break;
  }

  const result = [];
  for (const n of notices.values()) {
    const link = `${KISA_BASE}/kr/bbs/view.do?menuNo=205020&bbsId=B0000133&nttId=${n.nttId}`;
    let cveIds = [];
    let summary = '';
    try {
      const html = await (await fetchRetry(link, { headers })).text();
      const start = html.indexOf('class="content_html"');
      const body = start >= 0 ? html.slice(html.indexOf('>', start) + 1) : '';
      const end = body.indexOf('</div>\n\t\t</div>');
      const content = end > 0 ? body.slice(0, end) : body.slice(0, 20000);
      cveIds = [...new Set(content.match(/CVE-\d{4}-\d{4,}/g) || [])];
      const text = htmlToText(content);
      const cut = text.indexOf('□ 영향을 받는');
      summary = (cut > 0 ? text.slice(0, cut) : text).slice(0, 800).trim();
    } catch (e) {
      console.warn(`KISA detail fetch failed (${n.nttId}):`, e.message);
    }
    result.push({ ...n, link, cveIds, summary });
  }
  return result;
}

async function addEpss(items) {
  const ids = items.filter((i) => i.kind === 'cve').map((i) => i.id);
  const scores = new Map();
  for (let i = 0; i < ids.length; i += 100) {
    const res = await fetchRetry(`${EPSS_URL}?cve=${ids.slice(i, i + 100).join(',')}&limit=100`);
    for (const row of (await res.json()).data || []) scores.set(row.cve, Number(row.epss));
  }
  for (const item of items) item.epss = scores.get(item.id) ?? null;
}

// ---------------------------------------------------------------- 조립

function write(payload) {
  fs.mkdirSync(path.dirname(OUT_FILE), { recursive: true });
  fs.writeFileSync(OUT_FILE, JSON.stringify(payload));
}

const optional = async (name, status, fn, fallback) => {
  try {
    const value = await fn();
    status[name] = true;
    return value;
  } catch (e) {
    console.warn(`${name} failed:`, e.message);
    status[name] = false;
    return fallback;
  }
};

async function buildFeed() {
  const now = Date.now();
  if (!API_KEY) {
    if (process.env.CI) throw new Error('VULNCHECK_API_KEY environment variable is missing in CI!');
    console.warn('VULNCHECK_API_KEY is missing: keeping an existing cves.json or writing an empty one.');
    if (!fs.existsSync(OUT_FILE)) {
      write({ generatedAt: new Date(now).toISOString(), windowDays: 0, status: {}, stats: {}, items: [] });
    }
    return;
  }

  const status = {};
  const kev = await optional('kev', status, fetchKev, new Map());
  const notices = await optional('kisa', status, () => fetchKisa(now), []);

  const maxDays = WINDOW_OPTIONS[0];
  const published = await fetchPublishedSince(new Date(now - maxDays * DAY), new Date(now));
  const highRisk = published.map(toItem).filter((i) => !isLowRisk(i.cvss));

  const within = (days) => highRisk.filter((i) => Date.parse(i.publishedAt) >= now - days * DAY);
  const windowDays = WINDOW_OPTIONS.find((d) => within(d).length <= MAX_ITEMS) ?? WINDOW_OPTIONS.at(-1);
  const items = new Map(within(windowDays).map((i) => [i.id, i]));

  // 최근 KEV 등재분과 KISA 공지의 관련 CVE는 게시일/점수 정보를 따로 조회한다
  const kevCutoff = kstDate(now - LOW_VOLUME_DAYS * DAY);
  const recentKev = [...kev].filter(([, k]) => k.dateAdded >= kevCutoff).map(([id]) => id);
  const known = new Map(published.map((c) => [c.id, c]));
  const wanted = new Set([...recentKev, ...notices.flatMap((n) => n.cveIds.slice(0, 30))]);
  const looked = await lookupCves([...wanted].filter((id) => !known.has(id)));
  const cveOf = (id) => known.get(id) || looked.get(id);

  // 악용이 확인된 CVE는 점수와 무관하게 포함한다
  for (const id of recentKev) {
    if (items.has(id)) continue;
    const k = kev.get(id);
    const item = cveOf(id)
      ? toItem(cveOf(id))
      : {
          ...toItem({ id, descriptions: [{ lang: 'en', value: k.description }] }),
          references: [`https://nvd.nist.gov/vuln/detail/${id}`]
        };
    if (item.products.length === 0) item.products = [{ vendor: k.vendor, product: k.product, versions: [] }];
    item.title = k.name || item.title;
    items.set(id, item);
  }
  for (const item of items.values()) {
    const k = kev.get(item.id);
    if (k) {
      item.kev = { dateAdded: k.dateAdded, dueDate: k.dueDate, action: k.action, ransomware: k.ransomware };
    }
  }

  const kisaItems = [];
  for (const n of notices) {
    const scores = n.cveIds.map((id) => (cveOf(id) ? pickScore(cveOf(id)) : null));
    const exploited = n.cveIds.filter((id) => kev.has(id));
    const scored = scores.filter((s) => s !== null);
    const max = scored.length ? Math.max(...scored) : null;
    // 관련 CVE 전부가 MEDIUM 이하로 확인되고 악용 사례가 없으면 제외
    if (n.cveIds.length && scored.length === n.cveIds.length && max < MIN_SCORE && !exploited.length) continue;
    // 일부만 점수가 확인되고 모두 낮으면 '미정'으로 둔다
    const score = max !== null && isLowRisk(max) ? null : max;
    const first = exploited.length ? kev.get(exploited[0]) : null;
    kisaItems.push({
      kind: 'kisa',
      id: `KISA-${n.nttId}`,
      title: n.title,
      description: n.summary || n.title,
      cvss: score,
      severity: severityOf(score),
      publishedAt: new Date(`${n.date}T00:00:00+09:00`).toISOString(),
      products: [],
      tags: [],
      relatedCves: n.cveIds,
      kev: first
        ? { dateAdded: first.dateAdded, dueDate: first.dueDate, action: '', ransomware: first.ransomware, cves: exploited }
        : null,
      epss: null,
      references: [n.link]
    });
  }

  const all = [...items.values(), ...kisaItems];
  await optional('epss', status, () => addEpss(all), null);

  // 화면에 표시하는 건수는 채택한 기간 기준
  const inWindow = published.map(toItem).filter((i) => Date.parse(i.publishedAt) >= now - windowDays * DAY);
  const stats = {
    published: inWindow.length,
    excludedLowRisk: inWindow.filter((i) => isLowRisk(i.cvss)).length
  };
  write({ generatedAt: new Date(now).toISOString(), windowDays, status, stats, items: all });
  console.log(
    `published(${maxDays}d)=${published.length}, highRiskOrUnscored=${highRisk.length}, window=${windowDays}d, ` +
      `publishedInWindow=${stats.published}, excludedInWindow=${stats.excludedLowRisk}, ` +
      `cve=${items.size}, kisa=${kisaItems.length}, recentKev=${recentKev.length}, status=${JSON.stringify(status)}`
  );
}

buildFeed().catch((err) => {
  console.error(err);
  process.exit(1);
});
