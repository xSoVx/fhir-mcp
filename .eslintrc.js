module.exports = {
  parser: '@typescript-eslint/parser',
  plugins: ['@typescript-eslint'],
  extends: [
    'eslint:recommended',
    'plugin:@typescript-eslint/recommended',
  ],
  parserOptions: {
    ecmaVersion: 2020,
    sourceType: 'module',
  },
  rules: {
    '@typescript-eslint/no-explicit-any': 'warn',
    '@typescript-eslint/no-unused-vars': 'error',
    '@typescript-eslint/explicit-function-return-type': 'off',
  },
  overrides: [
    {
      // Tool handlers and the security layer must not use `any`.
      files: ['**/src/tools/**/*.ts', '**/src/security/**/*.ts'],
      excludedFiles: ['**/*.test.ts', '**/tests/**'],
      rules: {
        '@typescript-eslint/no-explicit-any': 'error',
      },
    },
  ],
};