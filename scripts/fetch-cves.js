import fs from 'fs';
import path from 'path';

const CACHE_FILE = path.join(process.cwd(), 'public', 'cves.json');
const API_KEY = process.env.VULNCHECK_API_KEY;

const KISA_RSS_URL = 'https://www.boho.or.kr/kr/rss.do?bbsId=B0000133';
const KISA_UA = 'Mozilla/5.0 (compatible; SecVigilBot/1.0)';

const unCdata = (v) => (v || '').replace(/<!\[CDATA\[|\]\]>/g, '').trim();
const pick = (xml, tag) => unCdata((xml.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)</${tag}>`)) || [])[1]);
const htmlToText = (html) =>
  html
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|tr|li|div)>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s*/g, '\n')
    .trim();

// KISA 보호나라 보안공지 최근 7일분 수집 (실패해도 빌드는 계속 진행)
async function fetchKisaAdvisories() {
  try {
    const rssRes = await fetch(KISA_RSS_URL, { headers: { 'User-Agent': KISA_UA } });
    if (!rssRes.ok) throw new Error(`RSS status ${rssRes.status}`);
    const xml = await rssRes.text();
    const sevenDaysAgo = Date.now() - 7 * 24 * 60 * 60 * 1000;
    const items = (xml.match(/<item>[\s\S]*?<\/item>/g) || [])
      .map((it) => {
        const link = pick(it, 'link');
        return {
          title: pick(it, 'title'),
          link,
          pubDate: pick(it, 'pubDate'),
          nttId: (link.match(/nttId=(\d+)/) || [])[1]
        };
      })
      .filter((it) => it.nttId && new Date(`${it.pubDate}T00:00:00+09:00`).getTime() >= sevenDaysAgo);

    const advisories = [];
    for (const it of items) {
      let cveIds = [];
      let summary = '';
      try {
        const res = await fetch(it.link, { headers: { 'User-Agent': KISA_UA } });
        if (res.ok) {
          const html = await res.text();
          const start = html.indexOf('class="content_html"');
          const body = start >= 0 ? html.slice(start) : html;
          const end = body.indexOf('</div>\n\t\t</div>');
          const content = end > 0 ? body.slice(0, end) : body.slice(0, 20000);
          cveIds = [...new Set(content.match(/CVE-\d{4}-\d{4,}/g) || [])];
          const text = htmlToText(content);
          const cut = text.indexOf('□ 영향을 받는');
          summary = (cut > 0 ? text.slice(0, cut) : text).slice(0, 800).trim();
        }
      } catch (e) {
        console.warn(`KISA detail fetch failed (${it.nttId}):`, e.message);
      }
      advisories.push({ ...it, cveIds, summary });
    }
    console.log(`Fetched ${advisories.length} KISA advisories.`);
    return advisories;
  } catch (e) {
    console.warn('KISA advisories fetch failed, continuing without them:', e.message);
    return [];
  }
}

async function buildFeed() {
  const kisaAdvisories = await fetchKisaAdvisories();
  if (!API_KEY) {
    if (process.env.CI) {
      console.error('Error: VULNCHECK_API_KEY environment variable is missing in CI!');
      process.exit(1);
    }
    console.warn('Warning: VULNCHECK_API_KEY environment variable is missing. Generating fallback cves.json for local environment.');
    const fallbackPayload = {
      timestamp: Date.now(),
      lastUpdated: new Intl.DateTimeFormat('ko-KR', {
        timeZone: 'Asia/Seoul',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false
      }).format(new Date()),
      vulnerabilities: [],
      kisaAdvisories
    };
    fs.mkdirSync(path.dirname(CACHE_FILE), { recursive: true });
    fs.writeFileSync(CACHE_FILE, JSON.stringify(fallbackPayload, null, 2));
    return;
  }

  const now = new Date();
  const startDate = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString();
  const endDate = now.toISOString();

  // 결과는 게시일 오름차순(오래된 순)으로 오므로, 첫 페이지만 받으면 7일 구간의 가장 오래된 건만 얻는다.
  // 총 건수를 먼저 확인한 뒤 마지막 페이지(가장 최신 MAX_ITEMS건)를 가져온다.
  const MAX_ITEMS = 100;
  const baseUrl = `https://api.vulncheck.com/rest/json/cves/2.0?pubStartDate=${encodeURIComponent(
    startDate
  )}&pubEndDate=${encodeURIComponent(endDate)}&noRejected`;
  const headers = { Accept: 'application/json', apiKey: API_KEY };

  const getPage = async (startIndex, perPage) => {
    const res = await fetch(`${baseUrl}&startIndex=${startIndex}&resultsPerPage=${perPage}`, { headers });
    if (!res.ok) {
      throw new Error(`VulnCheck API failed with status ${res.status}`);
    }
    return res.json();
  };

  console.log('Fetching CVEs from VulnCheck API...');
  const probe = await getPage(0, 1);
  const totalResults = Number(probe.totalResults) || 0;
  const startIndex = Math.max(0, totalResults - MAX_ITEMS);
  const json = await getPage(startIndex, MAX_ITEMS);
  const rawItems = (json.vulnerabilities || [])
    .slice()
    .sort((x, y) => (y.cve?.published || '').localeCompare(x.cve?.published || ''));
  console.log(
    `totalResults=${totalResults}, startIndex=${startIndex}, got=${rawItems.length}, ` +
      `published ${rawItems.at(-1)?.cve?.published} ~ ${rawItems[0]?.cve?.published}`
  );

  const payload = {
    timestamp: Date.now(),
    lastUpdated: new Intl.DateTimeFormat('ko-KR', {
      timeZone: 'Asia/Seoul',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false
    }).format(now),
    vulnerabilities: rawItems,
    kisaAdvisories
  };

  fs.mkdirSync(path.dirname(CACHE_FILE), { recursive: true });
  fs.writeFileSync(CACHE_FILE, JSON.stringify(payload, null, 2));
  console.log(`Successfully generated cves.json with ${rawItems.length} items.`);
}

buildFeed().catch((err) => {
  console.error(err);
  process.exit(1);
});
