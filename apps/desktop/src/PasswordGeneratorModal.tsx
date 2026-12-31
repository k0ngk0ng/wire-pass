import { useEffect, useMemo, useRef, useState } from 'react';
import { useI18n } from './i18n';
import { CheckIcon, CopyIcon, RefreshIcon, WandIcon, XIcon } from './icons';
import {
  evaluatePasswordStrength,
  generateByOptions,
  loadSavedGeneratorOptions,
  normalizeGeneratorOptions,
  PasswordGeneratorOptions,
  saveGeneratorOptions,
  shouldInitializeGeneratorSession
} from './passwordGenerator';

export interface PasswordGeneratorViewProps {
  active: boolean;
  variant?: 'modal' | 'page';
  initialMode?: 'password' | 'passphrase';
  defaultOptions?: Partial<PasswordGeneratorOptions>;
  onClose?: () => void;
  onCopy: (value: string) => Promise<void> | void;
  onApply?: (value: string) => void;
}

export interface PasswordGeneratorModalProps {
  open: boolean;
  initialMode?: 'password' | 'passphrase';
  defaultOptions?: Partial<PasswordGeneratorOptions>;
  onClose: () => void;
  onCopy: (value: string) => Promise<void> | void;
  onApply?: (value: string) => void;
}

const LENGTH_PRESETS = [12, 16, 20, 24, 32];
const WORD_PRESETS = [4, 5, 6, 8];
const SEPARATORS = [
  { value: '-', zh: '-', en: '-' },
  { value: '_', zh: '_', en: '_' },
  { value: '.', zh: '.', en: '.' },
  { value: ' ', zh: '空格', en: 'Space' },
  { value: '', zh: '无', en: 'None' }
];

export function PasswordGeneratorView({
  active,
  variant = 'page',
  initialMode,
  defaultOptions,
  onClose,
  onCopy,
  onApply
}: PasswordGeneratorViewProps) {
  const { t } = useI18n();
  const [options, setOptions] = useState<PasswordGeneratorOptions>(() =>
    loadSavedGeneratorOptions(defaultOptions)
  );
  const [value, setValue] = useState('');
  const wasActiveRef = useRef(false);
  const defaultOptionsRef = useRef(defaultOptions);
  defaultOptionsRef.current = defaultOptions;
  const initialModeRef = useRef(initialMode);
  initialModeRef.current = initialMode;

  useEffect(() => {
    const shouldInit = shouldInitializeGeneratorSession(wasActiveRef.current, active);
    wasActiveRef.current = active;
    if (!shouldInit) {
      return;
    }
    const loaded = loadSavedGeneratorOptions(defaultOptionsRef.current);
    const mode = initialModeRef.current;
    const next = mode ? normalizeGeneratorOptions({ ...loaded, mode }) : loaded;
    setOptions(next);
    setValue(generateByOptions(next));
  }, [active]);

  const strength = useMemo(() => evaluatePasswordStrength(value), [value]);

  if (!active) {
    return null;
  }

  function updateOptions(patch: Partial<PasswordGeneratorOptions>) {
    const next = normalizeGeneratorOptions({ ...options, ...patch });
    setOptions(next);
    saveGeneratorOptions(next);
    setValue(generateByOptions(next));
  }

  function toggleCharset(key: 'uppercase' | 'lowercase' | 'digits' | 'symbols') {
    const activeCount =
      Number(options.uppercase) +
      Number(options.lowercase) +
      Number(options.digits) +
      Number(options.symbols);
    if (options[key] && activeCount <= 1) {
      return;
    }
    updateOptions({ [key]: !options[key] });
  }

  return (
    <>
      <div className={variant === 'modal' ? 'modal-header' : 'section-head pwgen-page-head'}>
        <div className={variant === 'modal' ? 'modal-title' : 'title-with-icon'}>
          <WandIcon size={16} />
          {variant === 'modal' ? (
            <h3>{t('密码生成器', 'Password Generator')}</h3>
          ) : (
            <h2>{t('密码生成器', 'Password Generator')}</h2>
          )}
        </div>
        {variant === 'modal' && onClose && (
          <button
            type="button"
            className="btn ghost icon-only"
            aria-label={t('关闭', 'Close')}
            onClick={onClose}
          >
            <XIcon size={14} />
          </button>
        )}
      </div>

      <div className={variant === 'modal' ? 'modal-body' : 'pwgen-page-body'}>
          <div className="seg-pair" role="tablist" aria-label={t('生成模式', 'Generator Mode')}>
            <button
              type="button"
              role="tab"
              aria-selected={options.mode === 'password'}
              className={`seg-tab ${options.mode === 'password' ? 'active' : ''}`}
              onClick={() => updateOptions({ mode: 'password' })}
            >
              {t('随机密码', 'Random Password')}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={options.mode === 'passphrase'}
              className={`seg-tab ${options.mode === 'passphrase' ? 'active' : ''}`}
              onClick={() => updateOptions({ mode: 'passphrase' })}
            >
              {t('词组密码', 'Passphrase')}
            </button>
          </div>

          <div className="pwgen-preview">
            <div className="input-row">
              <input
                id="pwgen-preview-input"
                aria-label={t('生成的密码', 'Generated password')}
                className="input mono pwgen-output"
                spellCheck={false}
                autoCorrect="off"
                autoCapitalize="off"
                value={value}
                onChange={(e) => setValue(e.target.value)}
              />
              <button
                type="button"
                className="btn ghost icon-only"
                aria-label={t('重新生成', 'Regenerate')}
                title={t('重新生成', 'Regenerate')}
                data-pwgen-regenerate="true"
                onClick={() => setValue(generateByOptions(options))}
              >
                <RefreshIcon size={14} />
              </button>
              <button
                type="button"
                className="btn ghost icon-only"
                aria-label={t('复制密码', 'Copy password')}
                title={t('复制密码', 'Copy password')}
                data-pwgen-copy="true"
                onClick={() => {
                  if (value) {
                    void onCopy(value);
                  }
                }}
              >
                <CopyIcon size={14} />
              </button>
            </div>

            <div className="pwgen-strength" data-pwgen-strength={strength.score}>
              <div className="strength-bars">
                {[1, 2, 3, 4].map((n) => (
                  <span
                    key={n}
                    className={`strength-seg ${strength.score >= n ? `lvl-${strength.score}` : ''}`}
                  />
                ))}
              </div>
              <div className="pwgen-strength-meta">
                <span className={`pwgen-strength-label lvl-${strength.score}`}>
                  {t(strength.labelZh, strength.labelEn)}
                </span>
                <span className="badge mono">{strength.entropyBits} bits</span>
                <span className="badge mono">
                  {t(`${strength.length} 位`, `${strength.length} chars`)}
                </span>
              </div>
            </div>
          </div>

          {options.mode === 'password' ? (
            <div className="form-grid">
              <div className="setting-block">
                <div className="section-head">
                  <label className="field-label" htmlFor="pwgen-length-range">
                    {t('密码长度', 'Length')}
                  </label>
                  <input
                    id="pwgen-length-number"
                    aria-label={t('密码长度数值', 'Password length number')}
                    type="number"
                    min={4}
                    max={128}
                    className="input mono pwgen-num-input"
                    spellCheck={false}
                    autoCorrect="off"
                    autoCapitalize="off"
                    value={options.length}
                    onChange={(e) => {
                      const parsed = Number(e.target.value);
                      if (Number.isFinite(parsed)) {
                        updateOptions({ length: parsed });
                      }
                    }}
                  />
                </div>
                <input
                  id="pwgen-length-range"
                  type="range"
                  min={4}
                  max={128}
                  className="pwgen-slider"
                  value={options.length}
                  onChange={(e) => updateOptions({ length: Number(e.target.value) })}
                />
                <div className="choice-row">
                  {LENGTH_PRESETS.map((len) => (
                    <button
                      key={len}
                      type="button"
                      className={`seg-btn mono ${options.length === len ? 'active choice' : ''}`}
                      onClick={() => updateOptions({ length: len })}
                    >
                      {len}
                    </button>
                  ))}
                </div>
              </div>

              <div className="setting-block">
                <span className="field-label">{t('包含字符', 'Characters')}</span>
                <div className="pwgen-charset-grid">
                  {(
                    [
                      ['uppercase', 'A–Z', t('大写', 'Upper')],
                      ['lowercase', 'a–z', t('小写', 'Lower')],
                      ['digits', '0–9', t('数字', 'Digits')],
                      ['symbols', '!@#$', t('符号', 'Symbols')]
                    ] as const
                  ).map(([key, sample, label]) => (
                    <button
                      key={key}
                      type="button"
                      aria-pressed={options[key]}
                      data-pwgen-charset={key}
                      className={`pwgen-charset-btn ${options[key] ? 'active' : ''}`}
                      onClick={() => toggleCharset(key)}
                    >
                      <span className="mono pwgen-charset-sample">{sample}</span>
                      <span>{label}</span>
                    </button>
                  ))}
                </div>
              </div>

              <div className="setting-list">
                <div className="setting-row">
                  <div className="setting-meta">
                    <span className="setting-title">{t('排除易混淆字符', 'Exclude ambiguous')}</span>
                    <span className="badge mono">0 O 1 l I</span>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={options.excludeAmbiguous}
                    aria-label={t('排除易混淆字符', 'Exclude ambiguous characters')}
                    className={`toggle-switch ${options.excludeAmbiguous ? 'on' : ''}`}
                    onClick={() => updateOptions({ excludeAmbiguous: !options.excludeAmbiguous })}
                  >
                    <span className="toggle-knob" />
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <div className="form-grid">
              <div className="setting-block">
                <div className="section-head">
                  <label className="field-label" htmlFor="pwgen-words-range">
                    {t('词数', 'Words')}
                  </label>
                  <span className="badge mono">{options.words}</span>
                </div>
                <input
                  id="pwgen-words-range"
                  type="range"
                  min={3}
                  max={12}
                  className="pwgen-slider"
                  value={options.words}
                  onChange={(e) => updateOptions({ words: Number(e.target.value) })}
                />
                <div className="choice-row">
                  {WORD_PRESETS.map((count) => (
                    <button
                      key={count}
                      type="button"
                      className={`seg-btn mono ${options.words === count ? 'active choice' : ''}`}
                      onClick={() => updateOptions({ words: count })}
                    >
                      {t(`${count} 词`, `${count} words`)}
                    </button>
                  ))}
                </div>
              </div>

              <div className="setting-block">
                <span className="field-label">{t('分隔符', 'Separator')}</span>
                <div className="choice-row">
                  {SEPARATORS.map((sep) => (
                    <button
                      key={sep.en}
                      type="button"
                      className={`seg-btn mono ${options.separator === sep.value ? 'active choice' : ''}`}
                      onClick={() => updateOptions({ separator: sep.value })}
                    >
                      {t(sep.zh, sep.en)}
                    </button>
                  ))}
                </div>
              </div>

              <div className="setting-list">
                <div className="setting-row">
                  <span className="setting-title">{t('首字母大写', 'Capitalize words')}</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={options.capitalize}
                    aria-label={t('首字母大写', 'Capitalize words')}
                    className={`toggle-switch ${options.capitalize ? 'on' : ''}`}
                    onClick={() => updateOptions({ capitalize: !options.capitalize })}
                  >
                    <span className="toggle-knob" />
                  </button>
                </div>
                <div className="setting-row">
                  <span className="setting-title">{t('包含数字', 'Include number')}</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={options.includeNumber}
                    aria-label={t('包含数字', 'Include number')}
                    className={`toggle-switch ${options.includeNumber ? 'on' : ''}`}
                    onClick={() => updateOptions({ includeNumber: !options.includeNumber })}
                  >
                    <span className="toggle-knob" />
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>

        <div className={variant === 'modal' ? 'modal-footer' : 'pwgen-page-footer'}>
          <button
            type="button"
            className="btn ghost"
            onClick={() => setValue(generateByOptions(options))}
          >
            <RefreshIcon size={14} />
            <span>{t('换一个', 'Regenerate')}</span>
          </button>
          <div className="pill-row">
            <button
              type="button"
              className={`btn ${onApply ? 'ghost' : 'primary'}`}
              disabled={!value}
              onClick={() => {
                if (value) {
                  void onCopy(value);
                }
              }}
            >
              <CopyIcon size={14} />
              <span>{t('复制', 'Copy')}</span>
            </button>
            {onApply && (
              <button
                type="button"
                className="btn primary"
                disabled={!value}
                data-pwgen-apply="true"
                onClick={() => {
                  if (value) {
                    onApply(value);
                    onClose?.();
                  }
                }}
              >
                <CheckIcon size={14} />
                <span>{t('填入密码', 'Use Password')}</span>
              </button>
            )}
          </div>
        </div>
    </>
  );
}

export function PasswordGeneratorModal({
  open,
  initialMode,
  defaultOptions,
  onClose,
  onCopy,
  onApply
}: PasswordGeneratorModalProps) {
  const { t } = useI18n();
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open) {
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        onCloseRef.current();
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [open]);

  if (!open) {
    return null;
  }

  return (
    <div
      className="modal-backdrop centered top-layer"
      role="dialog"
      aria-modal="true"
      aria-label={t('密码生成器', 'Password Generator')}
      data-password-generator-modal="true"
      onClick={onClose}
    >
      <div className="modal-card pwgen-modal" onClick={(e) => e.stopPropagation()}>
        <PasswordGeneratorView
          active={open}
          variant="modal"
          initialMode={initialMode}
          defaultOptions={defaultOptions}
          onClose={onClose}
          onCopy={onCopy}
          onApply={onApply}
        />
      </div>
    </div>
  );
}
