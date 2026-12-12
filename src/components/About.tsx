import type { ReactNode } from 'react';
import { type Feed, formatKst } from '../services/cveService';
import { RETENTION_DAYS } from '../services/savedItems';

// 수집 기준을 바꾸면 scripts/fetch-cves.js와 함께 이 안내도 고쳐야 한다.
const SOURCES = [
  {
    name: 'VulnCheck (CVE)',
    url: 'https://vulncheck.com/',
    text: 'CVE 설명, CVSS 점수, 영향 제품. 게시일 기준 최근 1~3일'
  },
  {
    name: 'CISA KEV',
    url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    text: '실제 공격에 악용된 것으로 확인된 취약점 목록. 최근 7일 등재분은 점수와 관계없이 포함'
  },
  {
    name: 'KISA 보호나라 보안공지',
    url: 'https://www.boho.or.kr/kr/bbs/list.do?menuNo=205020&bbsId=B0000133',
    text: '최근 7일 공지. 점수는 관련 CVE 중 확인된 최고 점수'
  },
  {
    name: 'FIRST EPSS',
    url: 'https://www.first.org/epss/',
    text: '앞으로 30일 안에 악용이 관측될 확률. 새 CVE는 값이 없을 수 있음'
  }
];

const CRITERIA: [string, string][] = [
  ['수집 대상', 'CVSS 4.0 이상과 점수 미정. 4.0 미만(Low)은 악용이 확인된 경우만 포함'],
  ['CVE 기간', '3일치를 기준으로 300건이 넘으면 2일, 1일로 줄임. 1일치가 넘으면 모두 표시'],
  ['등급', 'Critical 9.0 이상 · High 7.0~8.9 · Medium 4.0~6.9 · 점수가 없으면 점수 미정'],
  ['표시 순서', '악용 확인 → KISA 공지 → Critical → High → 점수 미정 → Medium → Low. 같으면 EPSS, 최신순'],
  ['갱신', '3시간 간격 예약 수집(지연되거나 건너뛸 수 있음). 24시간 넘게 갱신이 없으면 경고 표시']
];

const FEATURES: [string, string][] = [
  ['요약 숫자와 필터', '긴급, 고위험, 중간, 악용중, KISA 공지만 골라 보기'],
  ['검색', 'CVE 번호, 제목, 제품명 검색. 수집된 항목 안에서만 찾고, 없는 CVE 번호는 NVD 링크 제공'],
  [
    '관심 제품 설정',
    '선택한 제품만 표시. KISA 공지는 항상 표시. 제품 정보가 없으면 제목과 설명으로 비교하며, Go처럼 제품명에 드러나지 않는 언어는 잘 걸리지 않음'
  ],
  ['관심 항목', `별 버튼으로 저장해 따로 모아 보기. 등록 후 ${RETENTION_DAYS}일 보관`],
  ['상세 보기', '개요, 영향 제품과 버전, 조치 안내, 관련 링크'],
  ['정보 복사 및 공유', '번호, 등급, 제목, 조치, 링크를 클립보드에 복사']
];

const NOTICES = [
  '전체 취약점 목록이 아닙니다. 목록에 없다고 안전한 것은 아닙니다.',
  '점수와 영향 제품은 이후 바뀔 수 있습니다. 조치 전에 제조사 권고문을 확인하십시오.',
  '악용 항목의 조치 기한은 미국 연방기관에 적용되는 날짜입니다.',
  '알림 기능은 없습니다. 직접 접속해 확인해야 합니다.',
  '관심 제품과 관심 항목은 이 브라우저에만 저장되며 서버로 보내지 않습니다. 브라우저 데이터를 지우면 사라집니다.',
  'CISA, FIRST, KISA, VulnCheck의 공식 서비스가 아닙니다.'
];

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="bg-slate-900 border border-slate-800 rounded-2xl p-4 space-y-2.5">
      <h2 className="text-sm font-bold text-white">{title}</h2>
      {children}
    </section>
  );
}

function Terms({ items }: { items: [string, string][] }) {
  return (
    <dl className="space-y-2">
      {items.map(([term, text]) => (
        <div key={term}>
          <dt className="font-bold text-indigo-300">{term}</dt>
          <dd className="text-slate-400 leading-relaxed">{text}</dd>
        </div>
      ))}
    </dl>
  );
}

export default function About({ feed }: { feed: Feed | null }) {
  return (
    <div className="space-y-3 text-xs select-text">
      <Section title="SecVigil 소개">
        <p className="text-slate-300 leading-relaxed">
          새로 게시된 취약점, 실제 악용이 확인된 취약점, KISA 보안공지를 모아 먼저 조치할 순서로 보여줍니다.
        </p>
        {feed && (
          <p className="text-slate-400">
            현재 데이터: {formatKst(feed.generatedAt, true)}(한국시간) 수집 · 총 {feed.items.length}건 · CVE 최근{' '}
            {feed.windowDays}일
          </p>
        )}
      </Section>

      <Section title="자료 출처">
        <ul className="space-y-2">
          {SOURCES.map((s) => (
            <li key={s.name}>
              <a href={s.url} target="_blank" rel="noreferrer" className="font-bold text-indigo-300 underline">
                {s.name}
              </a>
              <p className="text-slate-400 leading-relaxed">{s.text}</p>
            </li>
          ))}
        </ul>
      </Section>

      <Section title="수집·표시 기준">
        <Terms items={CRITERIA} />
      </Section>

      <Section title="기능">
        <Terms items={FEATURES} />
      </Section>

      <Section title="이용 시 주의">
        <ul className="list-disc pl-4 space-y-1.5 text-slate-400 leading-relaxed">
          {NOTICES.map((n) => (
            <li key={n}>{n}</li>
          ))}
        </ul>
      </Section>
    </div>
  );
}
