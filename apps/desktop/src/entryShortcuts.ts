export type EntryShortcutAction =
  | 'copy_password'
  | 'copy_username'
  | 'copy_totp'
  | 'copy_url'
  | 'open_url'
  | 'edit_entry'
  | 'clone_entry'
  | 'delete_entry'
  | 'focus_search'
  | 'select_next'
  | 'select_prev';

export interface EntryShortcutEvent {
  key: string;
  ctrlKey: boolean;
  metaKey: boolean;
  shiftKey: boolean;
  altKey: boolean;
}

export interface EntryShortcutContext {
  isMac: boolean;
  hasSelectedEntry: boolean;
  isEditableTarget: boolean;
  isSearchInput: boolean;
  hasTextSelection: boolean;
  isReadOnly: boolean;
  inTrash: boolean;
}

export interface CopyEventContext {
  hasSelectedEntry: boolean;
  isEditableTarget: boolean;
  hasTextSelection: boolean;
}

export function resolveEntryShortcut(
  e: EntryShortcutEvent,
  ctx: EntryShortcutContext
): EntryShortcutAction | null {
  if (e.altKey) {
    return null;
  }
  const primary = ctx.isMac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
  const noMods = !e.metaKey && !e.ctrlKey && !e.shiftKey;
  const key = e.key.toLowerCase();

  if (primary && !e.shiftKey && key === 'f') {
    return 'focus_search';
  }

  if (noMods && e.key === 'ArrowDown') {
    return !ctx.isEditableTarget || ctx.isSearchInput ? 'select_next' : null;
  }
  if (noMods && e.key === 'ArrowUp') {
    return !ctx.isEditableTarget || ctx.isSearchInput ? 'select_prev' : null;
  }

  if (ctx.isEditableTarget || !ctx.hasSelectedEntry) {
    return null;
  }

  if (primary && !e.shiftKey && key === 'c') {
    return ctx.hasTextSelection ? null : 'copy_password';
  }
  if (primary && !e.shiftKey && key === 'b') {
    return 'copy_username';
  }
  if (primary && !e.shiftKey && key === 't') {
    return 'copy_totp';
  }
  if (primary && !e.shiftKey && key === 'u') {
    return 'copy_url';
  }
  if (primary && e.shiftKey && key === 'u') {
    return 'open_url';
  }
  if (primary && !e.shiftKey && key === 'e') {
    return ctx.isReadOnly ? null : 'edit_entry';
  }
  if (primary && !e.shiftKey && key === 'd') {
    return ctx.isReadOnly || ctx.inTrash ? null : 'clone_entry';
  }
  if (
    (noMods && e.key === 'Delete') ||
    (ctx.isMac && primary && !e.shiftKey && e.key === 'Backspace')
  ) {
    return ctx.isReadOnly || ctx.inTrash ? null : 'delete_entry';
  }

  return null;
}

export function shouldInterceptCopyEvent(ctx: CopyEventContext): boolean {
  return ctx.hasSelectedEntry && !ctx.isEditableTarget && !ctx.hasTextSelection;
}

export function isCloseWindowShortcut(e: EntryShortcutEvent, isMac: boolean): boolean {
  if (e.altKey || e.shiftKey) {
    return false;
  }
  const primary = isMac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
  return primary && e.key.toLowerCase() === 'w';
}

export function computeAdjacentEntryUuid(
  uuids: readonly string[],
  selectedUuid: string | null,
  direction: 'next' | 'prev'
): string | null {
  if (uuids.length === 0) {
    return null;
  }
  if (!selectedUuid) {
    return direction === 'next' ? (uuids[0] ?? null) : (uuids[uuids.length - 1] ?? null);
  }
  const index = uuids.indexOf(selectedUuid);
  if (index < 0) {
    return direction === 'next' ? (uuids[0] ?? null) : (uuids[uuids.length - 1] ?? null);
  }
  const nextIndex =
    direction === 'next' ? Math.min(uuids.length - 1, index + 1) : Math.max(0, index - 1);
  return uuids[nextIndex] ?? null;
}

export function isEditableTargetElement(target: EventTarget | null): boolean {
  if (!target || typeof target !== 'object') {
    return false;
  }
  const el = target as HTMLElement;
  const tag = el.tagName?.toUpperCase();
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') {
    return true;
  }
  if (el.isContentEditable) {
    return true;
  }
  return Boolean(typeof el.closest === 'function' && el.closest('[contenteditable="true"]'));
}

export function hasActiveTextSelection(): boolean {
  if (typeof window === 'undefined' || typeof window.getSelection !== 'function') {
    return false;
  }
  const text = window.getSelection()?.toString() ?? '';
  return text.length > 0;
}
