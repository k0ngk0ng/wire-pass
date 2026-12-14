import js from '@eslint/js';
import globals from 'globals';
import tseslint from 'typescript-eslint';

const wirePassPlugin = {
  rules: {
    'no-comments': {
      meta: {
        type: 'problem',
        schema: [],
        messages: {
          forbidden: 'Comments are forbidden in code files.'
        }
      },
      create(context) {
        return {
          Program() {
            const comments = context.sourceCode.getAllComments();
            for (const comment of comments) {
              context.report({
                loc: comment.loc,
                messageId: 'forbidden'
              });
            }
          }
        };
      }
    }
  }
};

export default tseslint.config(
  {
    ignores: [
      '**/node_modules/**',
      '**/dist/**',
      '**/target/**',
      '**/test-results/**',
      'apps/desktop/src-tauri/**'
    ]
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['**/*.{ts,tsx,js,mjs}'],
    plugins: {
      'wire-pass': wirePassPlugin
    },
    languageOptions: {
      globals: {
        ...globals.browser,
        ...globals.node,
        chrome: 'readonly'
      }
    },
    rules: {
      'wire-pass/no-comments': 'error',
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-var': 'error',
      'prefer-const': 'error',
      'eqeqeq': ['error', 'always'],
      'no-restricted-properties': [
        'error',
        {
          property: 'innerHTML',
          message: 'Use textContent or React rendering instead of innerHTML.'
        }
      ]
    }
  },
  {
    files: ['**/*.{ts,tsx}'],
    rules: {
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/naming-convention': [
        'error',
        {
          selector: 'typeLike',
          format: ['PascalCase']
        },
        {
          selector: 'variable',
          format: ['camelCase', 'UPPER_CASE', 'PascalCase']
        },
        {
          selector: 'function',
          format: ['camelCase', 'PascalCase']
        }
      ]
    }
  },
  {
    files: ['apps/browser-extension/src/**/*.{ts,tsx}'],
    rules: {
      'no-restricted-globals': [
        'error',
        {
          name: 'localStorage',
          message: 'Browser extension must never persist keys or secrets to localStorage.'
        }
      ],
      'no-restricted-properties': [
        'error',
        {
          object: 'storage',
          property: 'local',
          message: 'Use chrome.storage.session for ephemeral in-memory keys only.'
        },
        {
          property: 'innerHTML',
          message: 'Use textContent or React rendering instead of innerHTML.'
        }
      ]
    }
  }
);
