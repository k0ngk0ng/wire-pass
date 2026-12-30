export interface FolderSearchNode {
  uuid: string;
  name: string;
  is_recycle_bin: boolean;
  entry_count: number;
  children: FolderSearchNode[];
}

export interface MatchedFolder {
  uuid: string;
  name: string;
  path: string;
  entryCount: number;
  folderCount: number;
  isRecycleBin: boolean;
}

export function searchMatchedFolders(
  root: FolderSearchNode | null,
  rawQuery: string,
  includeRecycleBin: boolean
): MatchedFolder[] {
  if (!root) {
    return [];
  }
  const trimmed = rawQuery.trim().toLowerCase();
  if (!trimmed) {
    return [];
  }
  const tokens = trimmed.split(/\s+/).filter(Boolean);
  const hits: Array<{ item: MatchedFolder; rank: number }> = [];

  const walk = (node: FolderSearchNode, parents: string[]) => {
    for (const child of node.children) {
      if (child.is_recycle_bin && !includeRecycleBin) {
        continue;
      }
      const nextParents = [...parents, child.name];
      const fullPath = nextParents.join(' / ');
      const nameLower = child.name.toLowerCase();
      const pathLower = fullPath.toLowerCase();
      const matched = tokens.every((tok) => pathLower.includes(tok));
      if (matched) {
        const subFolderCount = child.children.filter((c) => !c.is_recycle_bin).length;
        const rank =
          nameLower === trimmed
            ? 0
            : nameLower.startsWith(trimmed)
              ? 1
              : nameLower.includes(trimmed)
                ? 2
                : 3;
        hits.push({
          rank,
          item: {
            uuid: child.uuid,
            name: child.name,
            path: fullPath,
            entryCount: child.entry_count,
            folderCount: subFolderCount,
            isRecycleBin: child.is_recycle_bin
          }
        });
      }
      walk(child, nextParents);
    }
  };

  walk(root, []);
  hits.sort((a, b) => a.rank - b.rank || a.item.path.localeCompare(b.item.path));
  return hits.map((h) => h.item);
}

export interface SidebarFolderClickInput {
  currentExpanded: ReadonlySet<string>;
  ancestors: readonly string[];
  targetUuid: string;
  hasChildren: boolean;
  wasAlreadyActive: boolean;
}

export function computeNextExpandedGroupsOnSidebarClick(
  input: SidebarFolderClickInput
): Set<string> {
  const next = new Set(input.currentExpanded);
  for (const id of input.ancestors) {
    if (id !== input.targetUuid) {
      next.add(id);
    }
  }
  if (!input.hasChildren) {
    return next;
  }
  if (input.wasAlreadyActive && next.has(input.targetUuid)) {
    next.delete(input.targetUuid);
  } else {
    next.add(input.targetUuid);
  }
  return next;
}

export function normalizeEntryUrls(urls: readonly string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of urls) {
    const trimmed = raw.trim();
    if (!trimmed) {
      continue;
    }
    const key = trimmed.toLowerCase();
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    out.push(trimmed);
  }
  return out;
}

export function getEntryUrls(entry: { url?: string | null; urls?: readonly string[] | null }): string[] {
  if (entry.urls && entry.urls.length > 0) {
    const normalized = normalizeEntryUrls(entry.urls);
    if (normalized.length > 0) {
      return normalized;
    }
  }
  const single = entry.url?.trim() ?? '';
  return single ? [single] : [];
}

export function clampContextMenuPosition(
  x: number,
  y: number,
  menuW: number,
  menuH: number,
  viewW: number,
  viewH: number
): { left: number; top: number } {
  const margin = 8;
  const maxLeft = Math.max(margin, viewW - menuW - margin);
  const maxTop = Math.max(margin, viewH - menuH - margin);
  return {
    left: Math.min(Math.max(margin, x), maxLeft),
    top: Math.min(Math.max(margin, y), maxTop)
  };
}

export function isFilePermissionError(message: string | null | undefined): boolean {
  if (!message) {
    return false;
  }
  const lower = message.toLowerCase();
  return (
    lower.includes('operation not permitted') ||
    lower.includes('os error 1)') ||
    lower.includes('permission denied') ||
    lower.includes('os error 13)')
  );
}

export interface UnlockFocusContext {
  booting: boolean;
  showWizard: boolean;
  isVaultView: boolean;
  isLocked: boolean;
  passwordGeneratorOpen: boolean;
  activeElementId: string | null;
  force?: boolean;
}

export function shouldFocusUnlockPassword(ctx: UnlockFocusContext): boolean {
  if (
    ctx.booting ||
    ctx.showWizard ||
    !ctx.isVaultView ||
    !ctx.isLocked ||
    ctx.passwordGeneratorOpen
  ) {
    return false;
  }
  if (!ctx.force && ctx.activeElementId === 'unlock-kf') {
    return false;
  }
  return true;
}
