import type { Vulnerability } from './cveService';

// 관심 항목은 이 브라우저에만 저장하며, 등록 후 7일이 지나면 삭제한다.
export const RETENTION_DAYS = 7;
const DAY = 24 * 60 * 60 * 1000;
export const SAVED_KEY = 'secvigil_saved_items';

export interface SavedItem {
  savedAt: number;
  // 수집 목록에서 빠진 뒤에도 볼 수 있도록 내용을 함께 보관
  item: Vulnerability;
}

export const createSaved = (item: Vulnerability): SavedItem => ({ savedAt: Date.now(), item });

export const isExpired = (s: SavedItem, now: number) => now - s.savedAt >= RETENTION_DAYS * DAY;

export const daysLeft = (s: SavedItem, now: number) =>
  Math.min(RETENTION_DAYS, Math.max(1, Math.ceil((s.savedAt + RETENTION_DAYS * DAY - now) / DAY)));

export function loadSaved(): SavedItem[] {
  try {
    const list = JSON.parse(localStorage.getItem(SAVED_KEY) ?? '[]');
    if (!Array.isArray(list)) return [];
    const now = Date.now();
    return list.filter(
      (s): s is SavedItem =>
        typeof s?.savedAt === 'number' &&
        typeof s.item?.id === 'string' &&
        Array.isArray(s.item.products) &&
        Array.isArray(s.item.references) &&
        !isExpired(s as SavedItem, now)
    );
  } catch {
    return [];
  }
}
