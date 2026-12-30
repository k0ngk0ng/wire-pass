export type UpdateProgressStage =
  | 'connecting'
  | 'downloading'
  | 'verifying'
  | 'installing'
  | 'done'
  | 'cancelled'
  | 'error';

export interface UpdateDownloadProgress {
  stage: UpdateProgressStage;
  downloaded_bytes: number;
  total_bytes: number | null;
  percent: number | null;
  speed_bytes_per_sec: number;
  message?: string | null;
}

export function formatTransferBytes(bytes: number): string {
  const safe = Math.max(0, Number.isFinite(bytes) ? bytes : 0);
  if (safe < 1024) {
    return `${Math.round(safe)} B`;
  }
  if (safe < 1024 * 1024) {
    return `${(safe / 1024).toFixed(1)} KB`;
  }
  return `${(safe / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatTransferRate(bytesPerSec: number): string {
  return `${formatTransferBytes(bytesPerSec)}/s`;
}

export function computeUpdateProgressPercent(progress: UpdateDownloadProgress): number | null {
  if (progress.stage === 'verifying' || progress.stage === 'installing' || progress.stage === 'done') {
    return 100;
  }
  if (progress.stage !== 'downloading') {
    return null;
  }
  if (typeof progress.percent === 'number' && Number.isFinite(progress.percent)) {
    return Math.max(0, Math.min(100, Math.round(progress.percent)));
  }
  if (progress.total_bytes && progress.total_bytes > 0) {
    return Math.max(
      0,
      Math.min(100, Math.round((progress.downloaded_bytes * 100) / progress.total_bytes))
    );
  }
  return null;
}

export function formatUpdateProgressMeta(progress: UpdateDownloadProgress): string {
  if (progress.stage !== 'downloading') {
    return '';
  }
  const parts: string[] = [];
  if (progress.total_bytes && progress.total_bytes > 0) {
    parts.push(
      `${formatTransferBytes(progress.downloaded_bytes)} / ${formatTransferBytes(progress.total_bytes)}`
    );
  } else if (progress.downloaded_bytes > 0) {
    parts.push(formatTransferBytes(progress.downloaded_bytes));
  }
  if (progress.speed_bytes_per_sec > 0) {
    parts.push(formatTransferRate(progress.speed_bytes_per_sec));
  }
  const pct = computeUpdateProgressPercent(progress);
  if (pct !== null) {
    parts.push(`${pct}%`);
  }
  return parts.join(' · ');
}

export function resolveUpdateStageLabel(stage: UpdateProgressStage, locale: 'zh' | 'en'): string {
  switch (stage) {
    case 'connecting':
      return locale === 'zh' ? '正在连接下载节点…' : 'Connecting to download server…';
    case 'downloading':
      return locale === 'zh' ? '正在下载更新' : 'Downloading update';
    case 'verifying':
      return locale === 'zh' ? '正在校验 SHA-256…' : 'Verifying SHA-256…';
    case 'installing':
      return locale === 'zh' ? '正在安装更新…' : 'Installing update…';
    case 'done':
      return locale === 'zh' ? '更新已就绪' : 'Update ready';
    case 'cancelled':
      return locale === 'zh' ? '已取消下载' : 'Download cancelled';
    case 'error':
      return locale === 'zh' ? '下载失败' : 'Download failed';
    default:
      return locale === 'zh' ? '正在更新…' : 'Updating…';
  }
}
