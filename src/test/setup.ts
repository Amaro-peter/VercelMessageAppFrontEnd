import '@testing-library/jest-dom/vitest';
import { webcrypto } from 'node:crypto';
import { afterEach, beforeEach, vi } from 'vitest';
import { cleanup } from '@testing-library/react';

// jsdom's crypto has no SubtleCrypto; ML-KEM + AES-GCM need the real WebCrypto.
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
// jsdom does no layout, so it has no scrollIntoView (the chat scrolls to new messages).
Element.prototype.scrollIntoView = () => {};

beforeEach(() => {
  localStorage.clear();
  // Tests are hermetic: any network call must be stubbed by the test itself.
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    throw new Error(`Unexpected network call in test: ${url}`);
  }));
  vi.spyOn(console, 'log').mockImplementation(() => {});
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});
