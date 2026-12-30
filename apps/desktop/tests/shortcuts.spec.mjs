import assert from 'node:assert/strict';
import test from 'node:test';
import {
  computeAdjacentEntryUuid,
  isCloseWindowShortcut,
  resolveEntryShortcut,
  shouldInterceptCopyEvent
} from '../src/entryShortcuts.ts';

const baseMacCtx = {
  isMac: true,
  hasSelectedEntry: true,
  isEditableTarget: false,
  isSearchInput: false,
  hasTextSelection: false,
  isReadOnly: false,
  inTrash: false
};

const baseWinCtx = {
  ...baseMacCtx,
  isMac: false
};

function keyEv(key, mods = {}) {
  return {
    key,
    ctrlKey: Boolean(mods.ctrlKey),
    metaKey: Boolean(mods.metaKey),
    shiftKey: Boolean(mods.shiftKey),
    altKey: Boolean(mods.altKey)
  };
}

test('Cmd+C on macOS and Ctrl+C on non-macOS default to copying selected entry password', () => {
  assert.equal(resolveEntryShortcut(keyEv('c', { metaKey: true }), baseMacCtx), 'copy_password');
  assert.equal(resolveEntryShortcut(keyEv('C', { metaKey: true }), baseMacCtx), 'copy_password');
  assert.equal(resolveEntryShortcut(keyEv('c', { ctrlKey: true }), baseWinCtx), 'copy_password');
  assert.equal(resolveEntryShortcut(keyEv('c', { ctrlKey: true }), baseMacCtx), null);
});

test('Copy shortcut preserves native text selection and editable inputs', () => {
  assert.equal(
    resolveEntryShortcut(keyEv('c', { metaKey: true }), {
      ...baseMacCtx,
      hasTextSelection: true
    }),
    null
  );
  assert.equal(
    resolveEntryShortcut(keyEv('c', { metaKey: true }), {
      ...baseMacCtx,
      isEditableTarget: true
    }),
    null
  );
  assert.equal(
    resolveEntryShortcut(keyEv('c', { metaKey: true }), {
      ...baseMacCtx,
      hasSelectedEntry: false
    }),
    null
  );
  assert.equal(
    shouldInterceptCopyEvent({
      hasSelectedEntry: true,
      isEditableTarget: false,
      hasTextSelection: false
    }),
    true
  );
  assert.equal(
    shouldInterceptCopyEvent({
      hasSelectedEntry: true,
      isEditableTarget: false,
      hasTextSelection: true
    }),
    false
  );
  assert.equal(
    shouldInterceptCopyEvent({
      hasSelectedEntry: true,
      isEditableTarget: true,
      hasTextSelection: false
    }),
    false
  );
});

test('Selected entry supports copy username, TOTP, URL, open URL, edit, delete, and search focus', () => {
  assert.equal(resolveEntryShortcut(keyEv('b', { metaKey: true }), baseMacCtx), 'copy_username');
  assert.equal(resolveEntryShortcut(keyEv('b', { ctrlKey: true }), baseWinCtx), 'copy_username');
  assert.equal(resolveEntryShortcut(keyEv('t', { metaKey: true }), baseMacCtx), 'copy_totp');
  assert.equal(resolveEntryShortcut(keyEv('u', { metaKey: true }), baseMacCtx), 'copy_url');
  assert.equal(
    resolveEntryShortcut(keyEv('u', { metaKey: true, shiftKey: true }), baseMacCtx),
    'open_url'
  );
  assert.equal(resolveEntryShortcut(keyEv('e', { metaKey: true }), baseMacCtx), 'edit_entry');
  assert.equal(
    resolveEntryShortcut(keyEv('e', { metaKey: true }), { ...baseMacCtx, isReadOnly: true }),
    null
  );
  assert.equal(resolveEntryShortcut(keyEv('d', { metaKey: true }), baseMacCtx), 'clone_entry');
  assert.equal(resolveEntryShortcut(keyEv('d', { ctrlKey: true }), baseWinCtx), 'clone_entry');
  assert.equal(
    resolveEntryShortcut(keyEv('d', { metaKey: true }), { ...baseMacCtx, isReadOnly: true }),
    null
  );
  assert.equal(
    resolveEntryShortcut(keyEv('d', { metaKey: true }), { ...baseMacCtx, inTrash: true }),
    null
  );
  assert.equal(
    resolveEntryShortcut(keyEv('Backspace', { metaKey: true }), baseMacCtx),
    'delete_entry'
  );
  assert.equal(resolveEntryShortcut(keyEv('Delete'), baseWinCtx), 'delete_entry');
  assert.equal(
    resolveEntryShortcut(keyEv('Backspace', { metaKey: true }), {
      ...baseMacCtx,
      inTrash: true
    }),
    null
  );
  assert.equal(
    resolveEntryShortcut(keyEv('Backspace', { metaKey: true }), {
      ...baseMacCtx,
      isReadOnly: true
    }),
    null
  );
  assert.equal(
    resolveEntryShortcut(keyEv('f', { metaKey: true }), {
      ...baseMacCtx,
      hasSelectedEntry: false,
      isEditableTarget: true
    }),
    'focus_search'
  );
});

test('Arrow keys navigate entries in vault view and from search input but not general inputs', () => {
  assert.equal(resolveEntryShortcut(keyEv('ArrowDown'), baseMacCtx), 'select_next');
  assert.equal(resolveEntryShortcut(keyEv('ArrowUp'), baseMacCtx), 'select_prev');
  assert.equal(
    resolveEntryShortcut(keyEv('ArrowDown'), {
      ...baseMacCtx,
      isEditableTarget: true,
      isSearchInput: true
    }),
    'select_next'
  );
  assert.equal(
    resolveEntryShortcut(keyEv('ArrowDown'), {
      ...baseMacCtx,
      isEditableTarget: true,
      isSearchInput: false
    }),
    null
  );
});

test('computeAdjacentEntryUuid handles empty lists, initial selection, and boundary clamping', () => {
  assert.equal(computeAdjacentEntryUuid([], null, 'next'), null);
  assert.equal(computeAdjacentEntryUuid(['a', 'b', 'c'], null, 'next'), 'a');
  assert.equal(computeAdjacentEntryUuid(['a', 'b', 'c'], null, 'prev'), 'c');
  assert.equal(computeAdjacentEntryUuid(['a', 'b', 'c'], 'a', 'next'), 'b');
  assert.equal(computeAdjacentEntryUuid(['a', 'b', 'c'], 'c', 'next'), 'c');
  assert.equal(computeAdjacentEntryUuid(['a', 'b', 'c'], 'c', 'prev'), 'b');
  assert.equal(computeAdjacentEntryUuid(['a', 'b', 'c'], 'a', 'prev'), 'a');
});

test('Cmd+W on macOS and Ctrl+W on Windows/Linux match close/minimize-to-tray shortcut', () => {
  assert.equal(isCloseWindowShortcut(keyEv('w', { metaKey: true }), true), true);
  assert.equal(isCloseWindowShortcut(keyEv('W', { metaKey: true }), true), true);
  assert.equal(isCloseWindowShortcut(keyEv('w', { ctrlKey: true }), true), false);
  assert.equal(isCloseWindowShortcut(keyEv('w', { ctrlKey: true }), false), true);
  assert.equal(isCloseWindowShortcut(keyEv('W', { ctrlKey: true }), false), true);
  assert.equal(isCloseWindowShortcut(keyEv('w', { metaKey: true }), false), false);
  assert.equal(isCloseWindowShortcut(keyEv('w', { metaKey: true, shiftKey: true }), true), false);
  assert.equal(isCloseWindowShortcut(keyEv('w', { ctrlKey: true, altKey: true }), false), false);
});
