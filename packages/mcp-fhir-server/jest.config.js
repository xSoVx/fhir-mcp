/** @type {import('jest').Config} */
export default {
  preset: 'ts-jest/presets/default-esm',
  testEnvironment: 'node',
  extensionsToTreatAsEsm: ['.ts'],
  moduleNameMapper: {
    '^(\\.{1,2}/.*)\\.js$': '$1'
  },
  transform: {
    '^.+\\.tsx?$': ['ts-jest', {
      useESM: true,
      tsconfig: {
        module: 'es2022',
        target: 'es2022',
        moduleResolution: 'node'
      }
    }]
  },
  testMatch: [
    '**/tests/**/*.test.ts',
    '**/src/**/*.test.ts'
  ],
  collectCoverageFrom: [
    'src/**/*.ts',
    '!src/**/*.d.ts',
    '!src/tests/**',
    '!src/**/index.ts'
  ],
  coverageDirectory: 'coverage',
  coverageReporters: [
    'text',
    'lcov',
    'html'
  ],
  // Per-directory thresholds. They are a floor, not a goal: raise them as tests
  // are added. src/security/** (the security-critical path) and src/http.ts are
  // held at 80 or above on all four metrics (Requirement 9.3).
  // src/session-registry.ts is intentionally not listed here.
  coverageThreshold: {
    './src/security/': {
      branches: 80,
      functions: 80,
      lines: 80,
      statements: 80
    },
    './src/tools/': {
      branches: 58,
      functions: 64,
      lines: 80,
      statements: 77
    },
    './src/providers/': {
      // Measured with providers-stub-server.test.ts: statements 98.8,
      // branches 97.8, functions 100, lines 100.
      branches: 95,
      functions: 98,
      lines: 98,
      statements: 96
    },
    // src/http.ts is covered by the loopback, lifecycle and faults suites
    // (http-loopback, http-lifecycle, http-faults), which import the real entry
    // point in-process.
    './src/http.ts': {
      branches: 80,
      functions: 80,
      lines: 80,
      statements: 80
    },
    // src/core.ts is the single composition root (task 16.2), held at the same
    // bar as http.ts. It is exercised by core.test.ts and the http suites.
    './src/core.ts': {
      branches: 80,
      functions: 80,
      lines: 80,
      statements: 80
    },
    // src/tools/pipeline.ts is the single pipeline runner (task 16.4): every tool
    // call passes through it, so it is held at the same bar as core.ts. It is
    // exercised by pipeline.test.ts and every handler-level suite.
    './src/tools/pipeline.ts': {
      branches: 80,
      functions: 80,
      lines: 80,
      statements: 80
    },
    './src/http-listener.ts': {
      branches: 75,
      functions: 95,
      lines: 85,
      statements: 85
    }
  },
  setupFilesAfterEnv: ['<rootDir>/jest.setup.js'],
  testTimeout: 10000
};
