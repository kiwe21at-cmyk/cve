import { useState, useMemo, useEffect, useCallback } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Search,
  RefreshCw,
  ExternalLink,
  ChevronRight,
  Info,
  Clock,
  Layers,
  CheckCircle2,
  Share2,
  X,
  Filter,
  Flame,
  Radio,
  Loader2,
  Tags,
  Check,
  Star
} from 'lucide-react';
import {
  type Feed,
  type Vulnerability,
  fetchFeed,
  formatKst,
  matchesWatchlist,
  productLabel
} from './services/cveService';
import {
  type SavedItem,
  RETENTION_DAYS,
  SAVED_KEY,
  createSaved,
  daysLeft,
  isExpired,
  loadSaved
} from './services/savedItems';
import About from './components/About';

const PRESETS = [
  { title: '운영체제 (OS)', tags: ['Linux', 'Windows', 'macOS', 'Android', 'iOS', 'Red Hat', 'Ubuntu', 'Debian'] },
  {
    title: '소프트웨어 / 벤더',
    tags: ['WordPress', 'Apache', 'Nginx', 'Chrome', 'Microsoft', 'Oracle', 'Cisco', 'GitHub', 'Google', 'Apple', 'Docker', 'MySQL']
  },
  {
    title: '개발 언어 / 프레임워크',
    tags: ['Java', 'PHP', 'JavaScript', 'TypeScript', 'Python', 'Ruby', 'Go', 'C++', 'Vue', 'React', 'Spring Boot', 'Spring Framework', 'Node.js', 'Vite']
  }
];
const PRESET_TAGS = PRESETS.flatMap((p) => p.tags);
const WATCHLIST_KEY = 'secvigil_watchlist';
const PAGE_SIZE = 50;

export default function App() {
  const [feed, setFeed] = useState<Feed | null>(null);
  const [loadError, setLoadError] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const [selectedFilter, setSelectedFilter] = useState<'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'EXPLOITED' | 'KISA'>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedVuln, setSelectedVuln] = useState<Vulnerability | null>(null);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [copied, setCopied] = useState(false);
  const [visibleCount, setVisibleCount] = useState(PAGE_SIZE);
  const [isTagModalOpen, setIsTagModalOpen] = useState(false);
  const [newKeyword, setNewKeyword] = useState('');

  // 관심 제품 (비어 있으면 전체 표시)
  const [watchlist, setWatchlist] = useState<string[]>(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(WATCHLIST_KEY) ?? '[]');
      if (Array.isArray(saved)) return saved.filter((t) => typeof t === 'string');
    } catch {
      // ignore
    }
    return [];
  });

  useEffect(() => {
    try {
      localStorage.setItem(WATCHLIST_KEY, JSON.stringify(watchlist));
    } catch {
      // ignore
    }
  }, [watchlist]);

  // 관심 항목
  const [view, setView] = useState<'FEED' | 'SAVED' | 'ABOUT'>('FEED');
  const [saved, setSaved] = useState<SavedItem[]>(loadSaved);
  const [saveError, setSaveError] = useState(false);

  const activeSaved = useMemo(() => saved.filter((s) => !isExpired(s, now)), [saved, now]);
  const savedById = useMemo(() => new Map(activeSaved.map((s) => [s.item.id, s])), [activeSaved]);

  const persistSaved = (next: SavedItem[]) => {
    setSaved(next);
    try {
      localStorage.setItem(SAVED_KEY, JSON.stringify(next));
      setSaveError(false);
    } catch {
      setSaveError(true);
    }
  };

  const toggleSaved = (item: Vulnerability) => {
    persistSaved(
      savedById.has(item.id)
        ? activeSaved.filter((s) => s.item.id !== item.id)
        : [createSaved(item), ...activeSaved]
    );
  };

  const switchView = (next: 'FEED' | 'SAVED' | 'ABOUT') => {
    setView(next);
    setSearchQuery('');
    setVisibleCount(PAGE_SIZE);
  };

  const loadData = useCallback(async () => {
    setIsRefreshing(true);
    try {
      setFeed(await fetchFeed());
      setLoadError(false);
    } catch (err) {
      console.warn('Failed to fetch cves.json:', err);
      setLoadError(true);
    }
    setNow(Date.now());
    setIsRefreshing(false);
  }, []);

  // 초기 로드 및 5분 주기 확인
  useEffect(() => {
    const first = setTimeout(loadData, 0);
    const timer = setInterval(loadData, 5 * 60 * 1000);
    return () => {
      clearTimeout(first);
      clearInterval(timer);
    };
  }, [loadData]);

  const tagFilteredVulns = useMemo(
    () => (feed?.items ?? []).filter((v) => matchesWatchlist(v, watchlist)),
    [feed, watchlist]
  );

  const matchesQuery = (v: Vulnerability, query: string) =>
    !query ||
    [v.id, v.title, ...(v.relatedCves ?? []), ...v.products.map(productLabel)].some((t) =>
      t.toLowerCase().includes(query)
    );

  const filteredVulns = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return tagFilteredVulns.filter((v) => {
      if (selectedFilter === 'CRITICAL' && v.severity !== 'CRITICAL') return false;
      if (selectedFilter === 'HIGH' && v.severity !== 'HIGH') return false;
      if (selectedFilter === 'MEDIUM' && v.severity !== 'MEDIUM') return false;
      if (selectedFilter === 'EXPLOITED' && !v.kev) return false;
      if (selectedFilter === 'KISA' && v.kind !== 'kisa') return false;
      return matchesQuery(v, query);
    });
  }, [tagFilteredVulns, selectedFilter, searchQuery]);

  // 관심 항목은 최신 수집분이 있으면 그 내용을, 없으면 저장해 둔 내용을 보여준다
  const feedById = new Map((feed?.items ?? []).map((v) => [v.id, v]));
  const savedVulns = activeSaved
    .map((s) => feedById.get(s.item.id) ?? s.item)
    .filter((v) => matchesQuery(v, searchQuery.trim().toLowerCase()));
  const listVulns = view === 'SAVED' ? savedVulns : filteredVulns;

  const stats = useMemo(() => {
    const count = (fn: (v: Vulnerability) => boolean) => tagFilteredVulns.filter(fn).length;
    return {
      total: tagFilteredVulns.length,
      critical: count((v) => v.severity === 'CRITICAL'),
      high: count((v) => v.severity === 'HIGH'),
      exploited: count((v) => Boolean(v.kev)),
      kisa: count((v) => v.kind === 'kisa')
    };
  }, [tagFilteredVulns]);

  const toggleTag = (tag: string) =>
    setWatchlist((prev) => (prev.includes(tag) ? prev.filter((t) => t !== tag) : [...prev, tag]));

  const addKeyword = () => {
    const word = newKeyword.trim();
    if (word.length > 1 && !watchlist.some((t) => t.toLowerCase() === word.toLowerCase())) {
      setWatchlist([...watchlist, word]);
    }
    setNewKeyword('');
  };

  const solutionOf = (v: Vulnerability) => {
    if (v.kev?.action) return v.kev.action;
    if (v.kind === 'kisa') return 'KISA 보호나라 보안공지 원문의 영향 받는 제품과 해결 방안을 확인하십시오.';
    return '제조사 보안 권고문에서 패치 제공 여부와 완화 방법을 확인하십시오.';
  };

  const handleShare = (v: Vulnerability) => {
    const score = v.cvss === null ? '점수 미정' : `${v.severity} / CVSS ${v.cvss}`;
    const text = `[보안 취약점 알림]\n${v.id} (${score}${v.kev ? ' / 악용 확인' : ''})\n${v.title}\n조치: ${solutionOf(v)}\n${v.references[0] ?? ''}`;
    if (navigator.clipboard) {
      navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const isStale = feed !== null && now - Date.parse(feed.generatedAt) > 24 * 60 * 60 * 1000;
  const warnings = [
    loadError && '데이터를 불러오지 못했습니다.',
    isStale && '데이터가 24시간 이상 갱신되지 않았습니다.',
    feed?.status.kev === false && '악용 목록(CISA KEV) 대조에 실패해 악용 표시가 빠져 있습니다.',
    feed?.status.kisa === false && 'KISA 보안공지를 가져오지 못했습니다.',
    feed?.status.epss === false && 'EPSS 점수를 가져오지 못했습니다.'
  ].filter((w): w is string => Boolean(w));

  const getSeverityBadge = (severity: Vulnerability['severity'], cvss: number | null) => {
    const style = {
      CRITICAL: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
      HIGH: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
      MEDIUM: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
      LOW: 'bg-slate-500/15 text-slate-400 border-slate-500/30',
      UNKNOWN: 'bg-slate-500/15 text-slate-300 border-slate-500/30'
    }[severity];
    return (
      <span className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-bold border ${style}`}>
        {severity === 'CRITICAL' && <Flame className="w-3 h-3" />}
        {severity === 'HIGH' && <AlertTriangle className="w-3 h-3" />}
        {cvss === null ? '점수 미정' : `${severity} ${cvss}`}
      </span>
    );
  };

  const renderStar = (v: Vulnerability) => {
    const isSaved = savedById.has(v.id);
    return (
      <button
        onClick={(e) => {
          e.stopPropagation();
          toggleSaved(v);
        }}
        aria-label={isSaved ? '관심 항목 해제' : '관심 항목 등록'}
        aria-pressed={isSaved}
        title={isSaved ? '관심 항목 해제' : '관심 항목 등록'}
        className="p-1.5 rounded-lg hover:bg-slate-800 transition-colors"
      >
        <Star className={`w-4 h-4 ${isSaved ? 'fill-amber-400 text-amber-400' : 'text-slate-500'}`} />
      </button>
    );
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col max-w-md mx-auto relative shadow-2xl pb-8 font-sans select-none">
      {/* Top Header */}
      <header className="sticky top-0 z-30 bg-slate-900/95 backdrop-blur-md border-b border-slate-800 px-4 pt-4 pb-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-gradient-to-tr from-rose-500 to-indigo-600 flex items-center justify-center shadow-lg shadow-rose-500/20">
              <ShieldAlert className="w-5 h-5 text-white" />
            </div>
            <div>
              <div className="flex items-center gap-1.5">
                <h1 className="text-base font-black tracking-tight text-white">SecVigil</h1>
                <span className="text-[10px] font-bold bg-indigo-500/20 text-indigo-400 px-1.5 py-0.5 rounded border border-indigo-500/30">
                  MOBILE
                </span>
              </div>
              <p className="text-[11px] text-slate-400 leading-none mt-0.5">지금 조치할 보안 취약점</p>
            </div>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              onClick={loadData}
              disabled={isRefreshing}
              className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 transition-all active:scale-95 disabled:opacity-60"
              aria-label="새로고침"
              title="새로고침"
            >
              <RefreshCw className={`w-4 h-4 ${isRefreshing ? 'animate-spin text-indigo-400' : ''}`} />
            </button>
            <button
              onClick={() => setIsTagModalOpen(true)}
              className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 transition-all active:scale-95 relative group"
              aria-label="관심 제품 설정"
              title="관심 제품 설정"
            >
              <Filter className="w-4 h-4 text-slate-300 group-hover:text-indigo-400 transition-colors" />
              {watchlist.length > 0 && (
                <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-indigo-500 animate-pulse" />
              )}
            </button>
          </div>
        </div>

        {/* Status Banner */}
        <div className="mt-3 flex items-center justify-between bg-slate-800/80 rounded-xl px-3 py-1.5 border border-slate-700/60 text-[11px]">
          <span className="flex items-center gap-1.5 font-medium">
            <Radio className={`w-3.5 h-3.5 ${warnings.length ? 'text-amber-400' : 'text-emerald-400'}`} />
            <span className={warnings.length ? 'text-amber-300' : 'text-emerald-400'}>
              {feed ? `CVE 최근 ${feed.windowDays}일 · KEV/KISA 7일` : '불러오는 중'}
            </span>
          </span>
          <span className="text-slate-400 text-[10px] flex items-center gap-1">
            <Clock className="w-2.5 h-2.5" />
            {feed ? `${formatKst(feed.generatedAt, true)} 수집` : '-'}
          </span>
        </div>

        {/* Menu */}
        <nav className="mt-2 grid grid-cols-3 gap-1.5">
          {(
            [
              ['FEED', '취약점 목록'],
              ['SAVED', `관심 항목 ${activeSaved.length}`],
              ['ABOUT', '이용 안내']
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              onClick={() => switchView(key)}
              aria-current={view === key ? 'page' : undefined}
              className={`py-1.5 rounded-xl text-xs font-semibold flex items-center justify-center gap-1.5 transition-all ${
                view === key
                  ? 'bg-indigo-600 text-white shadow-sm'
                  : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
              }`}
            >
              {key === 'SAVED' && <Star className="w-3.5 h-3.5" />}
              {key === 'ABOUT' && <Info className="w-3.5 h-3.5" />}
              {label}
            </button>
          ))}
        </nav>

        {saveError && (
          <div className="mt-2 text-xs px-2.5 py-1.5 bg-amber-950/60 border border-amber-500/40 text-amber-200 rounded-lg">
            브라우저 저장에 실패해 관심 항목이 유지되지 않습니다.
          </div>
        )}

        {warnings.map((w) => (
          <div key={w} className="mt-2 text-xs px-2.5 py-1.5 bg-amber-950/60 border border-amber-500/40 text-amber-200 rounded-lg">
            {w}
          </div>
        ))}
      </header>

      {/* Main Content Area */}
      <main className="flex-1 px-4 pt-3 space-y-4">
        {view === 'FEED' && (
        <>
        {/* Tag Filter Settings Button */}
        <button
          onClick={() => setIsTagModalOpen(true)}
          className="w-full py-2.5 px-3.5 rounded-xl bg-slate-900 hover:bg-slate-850 border border-slate-800 text-slate-300 text-xs font-medium flex items-center justify-between transition-all shadow-md group"
        >
          <span className="flex items-center gap-2">
            <Tags className="w-4 h-4 text-indigo-400 group-hover:scale-110 transition-transform" />
            <span>관심 제품 설정</span>
          </span>
          <span className="px-2.5 py-0.5 rounded-lg bg-indigo-500/10 text-indigo-400 text-[11px] font-bold border border-indigo-500/25">
            {watchlist.length ? `${watchlist.length}개 선택` : '전체 표시'}
          </span>
        </button>

        {/* Quick Stats Grid */}
        <div className="grid grid-cols-4 gap-2">
          <div
            onClick={() => setSelectedFilter('ALL')}
            className={`p-2.5 rounded-xl border transition-all text-center cursor-pointer ${
              selectedFilter === 'ALL'
                ? 'bg-indigo-950/40 border-indigo-500/60 shadow-md shadow-indigo-500/10'
                : 'bg-slate-900 border-slate-800 hover:bg-slate-800/60'
            }`}
          >
            <div className="text-[10px] text-slate-400 font-medium">전체</div>
            <div className="text-lg font-black text-white">{stats.total}</div>
          </div>
          <div
            onClick={() => setSelectedFilter('CRITICAL')}
            className={`p-2.5 rounded-xl border transition-all text-center cursor-pointer ${
              selectedFilter === 'CRITICAL'
                ? 'bg-rose-950/40 border-rose-500/60 shadow-md shadow-rose-500/10'
                : 'bg-slate-900 border-slate-800 hover:bg-slate-800/60'
            }`}
          >
            <div className="text-[10px] text-rose-400 font-medium">긴급</div>
            <div className="text-lg font-black text-rose-400">{stats.critical}</div>
          </div>
          <div
            onClick={() => setSelectedFilter('HIGH')}
            className={`p-2.5 rounded-xl border transition-all text-center cursor-pointer ${
              selectedFilter === 'HIGH'
                ? 'bg-amber-950/40 border-amber-500/60 shadow-md shadow-amber-500/10'
                : 'bg-slate-900 border-slate-800 hover:bg-slate-800/60'
            }`}
          >
            <div className="text-[10px] text-amber-400 font-medium">고위험</div>
            <div className="text-lg font-black text-amber-400">{stats.high}</div>
          </div>
          <div
            onClick={() => setSelectedFilter('EXPLOITED')}
            className={`p-2.5 rounded-xl border transition-all text-center cursor-pointer ${
              selectedFilter === 'EXPLOITED'
                ? 'bg-red-950/40 border-red-500/60 shadow-md shadow-red-500/10'
                : 'bg-slate-900 border-slate-800 hover:bg-slate-800/60'
            }`}
          >
            <div className="text-[10px] text-red-400 font-medium">악용중</div>
            <div className="text-lg font-black text-red-400">{stats.exploited}</div>
          </div>
        </div>

        </>
        )}

        {view === 'ABOUT' && <About feed={feed} />}
        {view !== 'ABOUT' && (
        <>
        {/* Search Bar */}
        <div className="space-y-1.5">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="CVE 번호, 제품명 검색"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-slate-900 text-sm text-slate-100 placeholder-slate-400 pl-9 pr-8 py-2.5 rounded-xl border border-slate-800 focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition-all"
            />
            {searchQuery && (
              <button
                onClick={() => setSearchQuery('')}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 p-0.5"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          {/^CVE-\d{4}-\d{4,}$/i.test(searchQuery.trim()) && listVulns.length === 0 && (
            <a
              href={`https://nvd.nist.gov/vuln/detail/${searchQuery.trim().toUpperCase()}`}
              target="_blank"
              rel="noreferrer"
              className="w-full py-1.5 px-3 rounded-xl bg-indigo-950/60 border border-indigo-500/40 text-indigo-300 text-xs font-semibold flex items-center justify-center gap-1.5"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              수집 목록에 없음 · NVD에서 확인
            </a>
          )}
        </div>

        {/* Filter Chip Carousel */}
        {view === 'FEED' && (
        <div className="flex gap-1.5 overflow-x-auto no-scrollbar py-0.5">
          <button
            onClick={() => setSelectedFilter('ALL')}
            className={`px-3 py-1.5 rounded-xl text-xs font-semibold whitespace-nowrap transition-all ${
              selectedFilter === 'ALL'
                ? 'bg-indigo-600 text-white shadow-sm'
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            전체 피드
          </button>
          <button
            onClick={() => setSelectedFilter('CRITICAL')}
            className={`px-3 py-1.5 rounded-xl text-xs font-semibold whitespace-nowrap transition-all ${
              selectedFilter === 'CRITICAL'
                ? 'bg-rose-600 text-white shadow-sm'
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            긴급 (Critical)
          </button>
          <button
            onClick={() => setSelectedFilter('HIGH')}
            className={`px-3 py-1.5 rounded-xl text-xs font-semibold whitespace-nowrap transition-all ${
              selectedFilter === 'HIGH'
                ? 'bg-amber-600 text-white shadow-sm'
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            고위험 (High)
          </button>
          <button
            onClick={() => setSelectedFilter('MEDIUM')}
            className={`px-3 py-1.5 rounded-xl text-xs font-semibold whitespace-nowrap transition-all ${
              selectedFilter === 'MEDIUM'
                ? 'bg-sky-600 text-white shadow-sm'
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            중간 (Medium)
          </button>
          <button
            onClick={() => setSelectedFilter('EXPLOITED')}
            className={`px-3 py-1.5 rounded-xl text-xs font-semibold whitespace-nowrap transition-all ${
              selectedFilter === 'EXPLOITED'
                ? 'bg-red-600 text-white shadow-sm'
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            실제 공격 악용 (In Wild)
          </button>
          <button
            onClick={() => setSelectedFilter('KISA')}
            className={`px-3 py-1.5 rounded-xl text-xs font-semibold whitespace-nowrap transition-all flex items-center gap-1.5 ${
              selectedFilter === 'KISA'
                ? 'bg-blue-600 text-white shadow-sm'
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            <span>KISA 보안권고</span>
            <span className="text-[10px] px-1.5 py-0.2 rounded-full bg-blue-950 text-blue-300 font-bold border border-blue-500/30">
              {stats.kisa}
            </span>
          </button>
        </div>
        )}

        {/* List Header */}
        <div className="flex items-center justify-between text-xs text-slate-400 pt-1">
          <span>
            {view === 'SAVED'
              ? `관심 항목 ${listVulns.length}건 · 등록 후 ${RETENTION_DAYS}일 보관`
              : `우선순위순 ${listVulns.length}건`}
          </span>
          <span className="flex items-center gap-1 text-[11px] text-slate-400">
            카드 터치 시 상세 가이드
          </span>
        </div>

        {/* Vulnerability List Cards */}
        <div className="space-y-3">
          {view === 'FEED' && !feed && !loadError ? (
            <div className="p-12 text-center bg-slate-900/60 rounded-2xl border border-slate-800 space-y-3">
              <Loader2 className="w-8 h-8 text-indigo-400 animate-spin mx-auto" />
              <p className="text-sm font-semibold text-slate-200">취약점 목록을 불러오는 중입니다...</p>
            </div>
          ) : view === 'SAVED' && listVulns.length === 0 ? (
            <div className="p-8 text-center bg-slate-900/60 rounded-2xl border border-slate-800 space-y-3">
              <Star className="w-10 h-10 text-slate-500 mx-auto" />
              <p className="text-sm font-semibold text-slate-300">
                {activeSaved.length ? '검색 결과가 없습니다.' : '등록한 관심 항목이 없습니다.'}
              </p>
              <p className="text-xs text-slate-500 leading-relaxed">
                목록의 별 버튼으로 등록하면 {RETENTION_DAYS}일 동안 이 브라우저에 보관합니다.
              </p>
            </div>
          ) : listVulns.length === 0 ? (
            <div className="p-8 text-center bg-slate-900/60 rounded-2xl border border-slate-800 space-y-3">
              <ShieldCheck className="w-10 h-10 text-slate-500 mx-auto" />
              <p className="text-sm font-semibold text-slate-300">조건에 맞는 항목이 없습니다.</p>
              <p className="text-xs text-slate-500 leading-relaxed">
                수집 범위 안에서의 결과이며, 취약점이 없다는 뜻은 아닙니다.
              </p>
              {watchlist.length > 0 && (
                <button
                  onClick={() => setWatchlist([])}
                  className="mt-2 py-1.5 px-3 rounded-xl bg-indigo-600/30 hover:bg-indigo-600/50 text-indigo-300 text-xs font-semibold border border-indigo-500/40 transition-all"
                >
                  관심 제품 해제
                </button>
              )}
            </div>
          ) : (
            listVulns.slice(0, visibleCount).map((vuln) => (
              <div
                key={vuln.id}
                onClick={() => setSelectedVuln(vuln)}
                className="bg-slate-900/90 hover:bg-slate-850 border border-slate-800 hover:border-slate-700 rounded-2xl p-4 transition-all duration-150 active:scale-[0.99] cursor-pointer space-y-2.5 relative overflow-hidden group shadow-lg"
              >
                {/* Top Badges */}
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-bold text-slate-200 tracking-wide bg-slate-950 px-2.5 py-0.5 rounded border border-slate-800">
                      {vuln.id}
                    </span>
                    {vuln.kind === 'kisa' && (
                      <span className="text-[10px] text-indigo-400 font-semibold px-1.5 py-0.5 bg-indigo-500/10 rounded border border-indigo-500/20">
                        KISA
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-1.5">
                    {getSeverityBadge(vuln.severity, vuln.cvss)}
                    {renderStar(vuln)}
                  </div>
                </div>

                {/* Title */}
                <h3 className="text-sm font-bold text-slate-100 group-hover:text-indigo-300 transition-colors line-clamp-1">
                  {vuln.title}
                </h3>

                {/* Description Preview */}
                <p className="text-xs text-slate-400 line-clamp-2 leading-relaxed">
                  {vuln.description}
                </p>

                {/* Tags & Meta */}
                <div className="flex flex-wrap items-center gap-1.5 pt-1 text-[11px]">
                  {vuln.kev && (
                    <span className="inline-flex items-center gap-1 text-[10px] font-bold text-rose-400 bg-rose-500/10 px-2 py-0.5 rounded border border-rose-500/20">
                      <Flame className="w-3 h-3 text-rose-500" />
                      악용 확인
                    </span>
                  )}
                  {vuln.products[0] && (
                    <span className="text-[10px] text-slate-400 bg-slate-950 px-2 py-0.5 rounded border border-slate-800 truncate max-w-[180px]">
                      {productLabel(vuln.products[0])}
                    </span>
                  )}
                  {vuln.epss !== null && (
                    <span className="text-[10px] text-slate-400 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                      EPSS {(vuln.epss * 100).toFixed(1)}%
                    </span>
                  )}
                  <div className="ml-auto text-[10px] text-slate-400 flex items-center gap-1">
                    <Clock className="w-3 h-3" />
                    {formatKst(vuln.publishedAt)}
                  </div>
                </div>

                <div className="flex items-center justify-between pt-1 border-t border-slate-800 text-[11px] text-indigo-400 font-medium">
                  <span>상세 보기</span>
                  {view === 'SAVED' && savedById.has(vuln.id) && (
                    <span className="ml-auto mr-2 text-slate-400">
                      {daysLeft(savedById.get(vuln.id)!, now)}일 남음
                    </span>
                  )}
                  <ChevronRight className="w-3.5 h-3.5 text-slate-400 group-hover:translate-x-0.5 transition-transform" />
                </div>
              </div>
            ))
          )}
          {listVulns.length > visibleCount && (
            <button
              onClick={() => setVisibleCount(visibleCount + PAGE_SIZE)}
              className="w-full py-2.5 rounded-xl bg-slate-900 border border-slate-800 text-indigo-400 text-xs font-semibold"
            >
              더 보기 ({listVulns.length - visibleCount}건 남음)
            </button>
          )}
        </div>

        {view === 'FEED' && feed?.stats.published !== undefined && (
          <p className="text-[10px] text-slate-500 leading-relaxed text-center">
            CVE 최근 {feed.windowDays}일 게시 {feed.stats.published}건 중 CVSS 4.0 미만 {feed.stats.excludedLowRisk}건 제외. 점수 미정과 악용
            확인 항목은 포함합니다.
          </p>
        )}
        </>
        )}
      </main>

      {/* Tag Settings Modal */}
      {isTagModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4">
          <div
            className="w-full max-w-md bg-slate-900 border border-slate-800 rounded-2xl max-h-[85vh] flex flex-col shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div className="p-4 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <div className="w-8 h-8 rounded-lg bg-indigo-500/15 flex items-center justify-center text-indigo-400 border border-indigo-500/30">
                  <Tags className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-white">관심 제품 설정</h3>
                  <p className="text-[11px] text-slate-400">선택하지 않으면 전체를 표시합니다. KISA 공지는 항상 표시됩니다.</p>
                </div>
              </div>
              <button
                onClick={() => setIsTagModalOpen(false)}
                className="p-1.5 rounded-full bg-slate-800 text-slate-400 hover:text-white transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-4 space-y-4 overflow-y-auto flex-1 text-xs">
              <div className="flex gap-2">
                <input
                  value={newKeyword}
                  onChange={(e) => setNewKeyword(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && !e.nativeEvent.isComposing && addKeyword()}
                  placeholder="직접 추가 (예: FortiOS, TeamCity)"
                  className="flex-1 bg-slate-950 text-slate-100 px-3 py-2 rounded-xl border border-slate-800 focus:outline-none focus:border-indigo-500"
                />
                <button onClick={addKeyword} className="px-3 rounded-xl bg-indigo-600 text-white font-bold">
                  추가
                </button>
              </div>

              {[
                ...PRESETS,
                { title: '직접 추가한 항목', tags: watchlist.filter((t) => !PRESET_TAGS.includes(t)) }
              ].map(
                (group) =>
                  group.tags.length > 0 && (
                    <div key={group.title} className="space-y-2">
                      <h4 className="font-bold text-slate-300">{group.title}</h4>
                      <div className="flex flex-wrap gap-1.5">
                        {group.tags.map((tag) => {
                          const isSelected = watchlist.includes(tag);
                          return (
                            <button
                              key={tag}
                              onClick={() => toggleTag(tag)}
                              className={`px-3 py-1.5 rounded-xl border font-medium transition-all flex items-center gap-1.5 ${
                                isSelected
                                  ? 'bg-indigo-950/50 border-indigo-500/60 text-white'
                                  : 'bg-slate-950/60 border-slate-800 text-slate-400'
                              }`}
                            >
                              <span>{tag}</span>
                              {isSelected && <Check className="w-3 h-3 text-indigo-400" />}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  )
              )}
            </div>

            {/* Modal Footer */}
            <div className="p-4 border-t border-slate-800 bg-slate-900/95 flex gap-2">
              <button
                onClick={() => setWatchlist([])}
                className="py-2.5 px-4 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 font-bold text-xs"
              >
                전체 해제
              </button>
              <button
                onClick={() => setIsTagModalOpen(false)}
                className="flex-1 py-2.5 px-4 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-bold text-xs"
              >
                닫기
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Detail Modal / Bottom Sheet */}
      {selectedVuln && (
        <div className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-black/75 backdrop-blur-sm p-0 sm:p-4">
          <div
            className="w-full max-w-md bg-slate-900 border border-slate-800 rounded-t-3xl sm:rounded-2xl max-h-[88vh] flex flex-col shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Sheet Handle */}
            <div className="w-12 h-1.5 bg-slate-700 rounded-full mx-auto mt-3 mb-1 sm:hidden" />

            {/* Modal Header */}
            <div className="p-4 border-b border-slate-800 flex items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-sm font-bold text-white bg-slate-950 px-2.5 py-0.5 rounded border border-slate-800">
                    {selectedVuln.id}
                  </span>
                  {getSeverityBadge(selectedVuln.severity, selectedVuln.cvss)}
                </div>
                <h2 className="text-base font-bold text-slate-100 pt-1 leading-snug">
                  {selectedVuln.title}
                </h2>
              </div>
              <div className="flex items-center gap-1">
              {renderStar(selectedVuln)}
              <button
                onClick={() => setSelectedVuln(null)}
                className="p-1.5 rounded-full bg-slate-800 text-slate-400 hover:text-white transition-colors"
              >
                <X className="w-5 h-5" />
              </button>
              </div>
            </div>

            {/* Modal Scrollable Body */}
            <div className="p-4 space-y-4 overflow-y-auto flex-1 text-xs">
              {/* Exploited Alert Box */}
              {selectedVuln.kev && (
                <div className="p-3 bg-rose-500/10 border border-rose-500/30 rounded-xl flex items-start gap-2.5 text-rose-300">
                  <Flame className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
                  <div>
                    <h4 className="font-bold text-rose-200 text-xs">실제 공격에 악용됨 (CISA KEV {selectedVuln.kev.dateAdded} 등재)</h4>
                    <p className="text-[11px] text-rose-300/80 mt-0.5 leading-relaxed">
                      최우선으로 조치하십시오. 미국 연방기관 조치 기한: {selectedVuln.kev.dueDate}
                      {selectedVuln.kev.ransomware && ' · 랜섬웨어 악용 확인'}
                      {selectedVuln.kev.cves && ` · 해당 CVE: ${selectedVuln.kev.cves.join(', ')}`}
                    </p>
                  </div>
                </div>
              )}

              {/* Description */}
              <div className="space-y-1.5">
                <h4 className="font-bold text-slate-300 flex items-center gap-1.5">
                  <Info className="w-4 h-4 text-indigo-400" />
                  취약점 개요
                </h4>
                <p className="text-slate-300 leading-relaxed bg-slate-950/80 p-3 rounded-xl border border-slate-800">
                  {selectedVuln.description}
                </p>
              </div>

              {/* Affected Systems */}
              <div className="space-y-1.5">
                <h4 className="font-bold text-slate-300 flex items-center gap-1.5">
                  <Layers className="w-4 h-4 text-indigo-400" />
                  영향 받는 시스템 및 버전
                </h4>
                <div className="bg-slate-950/80 p-3 rounded-xl border border-slate-800 space-y-1.5">
                  {selectedVuln.products.length === 0 && (
                    <div className="text-slate-400 text-[11px]">제품 정보 미제공 · 아래 권고 링크를 확인하십시오.</div>
                  )}
                  {selectedVuln.products.map((p) => (
                    <div key={productLabel(p)} className="flex items-start gap-2 text-slate-300 font-mono text-[11px]">
                      <span className="w-1.5 h-1.5 rounded-full bg-rose-500 shrink-0 mt-1.5" />
                      <span>
                        {productLabel(p)}
                        {p.versions.length > 0 && ` (${p.versions.join(', ')})`}
                      </span>
                    </div>
                  ))}
                  {selectedVuln.relatedCves && selectedVuln.relatedCves.length > 0 && (
                    <div className="text-slate-400 text-[11px] break-words">
                      관련 CVE: {selectedVuln.relatedCves.join(', ')}
                    </div>
                  )}
                </div>
              </div>

              {/* Solution / Mitigation */}
              <div className="space-y-1.5">
                <h4 className="font-bold text-emerald-400 flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  대응 및 보안 조치 가이드
                </h4>
                <div className="bg-emerald-950/20 border border-emerald-500/30 p-3 rounded-xl text-emerald-200 leading-relaxed font-medium">
                  {solutionOf(selectedVuln)}
                </div>
              </div>

              {/* External References */}
              <div className="space-y-1.5">
                <h4 className="font-bold text-slate-300 flex items-center gap-1.5">
                  <ExternalLink className="w-4 h-4 text-slate-400" />
                  관련 보안 권고 링크
                </h4>
                <div className="space-y-1">
                  {selectedVuln.references.map((url, i) => (
                    <a
                      key={i}
                      href={url}
                      target="_blank"
                      rel="noreferrer"
                      className="block p-2 rounded-lg bg-slate-950/60 hover:bg-slate-950 border border-slate-800 text-indigo-400 hover:text-indigo-300 truncate"
                    >
                      {url}
                    </a>
                  ))}
                </div>
              </div>
            </div>

            {/* Modal Footer Actions */}
            <div className="p-3 border-t border-slate-800 bg-slate-900/95 flex gap-2">
              <button
                onClick={() => handleShare(selectedVuln)}
                className="flex-1 py-2.5 px-4 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-bold text-xs flex items-center justify-center gap-1.5 shadow-lg shadow-indigo-600/30 active:scale-95 transition-all"
              >
                <Share2 className="w-4 h-4" />
                {copied ? '정보 클립보드 복사됨!' : '정보 복사 및 공유'}
              </button>
              <button
                onClick={() => setSelectedVuln(null)}
                className="py-2.5 px-4 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 font-bold text-xs active:scale-95 transition-all"
              >
                닫기
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
