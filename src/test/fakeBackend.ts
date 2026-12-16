import { CryptoAlgorithm, CryptoProviderFactory } from '../e2e/factory/CryptoProviderFactory';
import type { ICryptoProvider } from '../e2e/interface/ICryptoProvider';

/**
 * In-memory stand-in for the Spring backend, behind `fetch`. It follows the same HTTP
 * contract the backend's own tests pin down (public keys, provision, claim, escrow, messages).
 */

interface StoredKey {
  userId: string;
  publicKey: string;
  algorithm: string;
  escrowedPrivateKey: string | null;
}

export interface StoredMessage {
  id: number;
  sender: string;
  receiver: string;
  content: string;
  timestamp: string;
  encrypted: boolean;
  encryptedData?: {
    encryptedContent: string;
    encryptedSymmetricKey: string;
    nonce: string;
    algorithm: string;
    timestamp: string;
  };
}

const USERS = ['userA@gmail.com', 'userB@gmail.com'];

const providerFor = (algorithmName: string): ICryptoProvider | null => {
  for (const id of Object.values(CryptoAlgorithm)) {
    const provider = CryptoProviderFactory.createProvider(id);
    if (provider.getAlgorithmName() === algorithmName) return provider;
  }
  return null;
};

export class FakeBackend {
  readonly keys = new Map<string, StoredKey>();
  readonly messages: StoredMessage[] = [];
  /** Private keys the fake generated through /provision, to check what the receiver can decrypt. */
  readonly generatedPrivateKeys = new Map<string, string>();

  readonly fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
    const method = (init?.method ?? 'GET').toUpperCase();
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    const path = decodeURIComponent(url.pathname).replace(/^.*?\/api/, '');
    let m: RegExpMatchArray | null;

    if (path === '/health') return json({ status: 'UP' });

    if (method === 'POST' && path === '/users/public-key') {
      const key: StoredKey = { userId: body.userId, publicKey: body.publicKey, algorithm: body.algorithm, escrowedPrivateKey: null };
      this.keys.set(body.userId, key);
      return json(view(key));
    }
    if (method === 'GET' && (m = path.match(/^\/users\/public-key\/([^/]+)$/))) {
      const key = this.keys.get(m[1]);
      return key ? json(view(key)) : status(404);
    }
    if (method === 'POST' && (m = path.match(/^\/users\/public-key\/([^/]+)\/provision$/))) {
      const userId = m[1];
      if (!USERS.includes(userId)) return status(400);
      const existing = this.keys.get(userId);
      if (existing) return json(view(existing));
      const provider = providerFor(body.algorithm);
      if (!provider) return status(400);
      const pair = await provider.generateKeyPair();
      const key: StoredKey = {
        userId,
        publicKey: provider.exportPublicKey(pair.publicKey),
        algorithm: body.algorithm,
        escrowedPrivateKey: provider.exportPrivateKey(pair.privateKey),
      };
      this.generatedPrivateKeys.set(userId, key.escrowedPrivateKey!);
      this.keys.set(userId, key);
      return json(view(key));
    }
    if (method === 'POST' && (m = path.match(/^\/users\/public-key\/([^/]+)\/claim$/))) {
      const key = this.keys.get(m[1]);
      if (!key?.escrowedPrivateKey) return status(404);
      if (key.algorithm !== body.algorithm) return json({ pendingAlgorithm: key.algorithm }, 409);
      const privateKey = key.escrowedPrivateKey;
      key.escrowedPrivateKey = null;
      return json({ userId: key.userId, publicKey: key.publicKey, privateKey, algorithm: key.algorithm });
    }
    if (method === 'POST' && (m = path.match(/^\/users\/public-key\/([^/]+)\/escrow$/))) {
      const key = this.keys.get(m[1]);
      if (!key || key.publicKey !== body.publicKey) return status(409);
      key.escrowedPrivateKey = body.privateKey;
      return json(view(key));
    }
    if (method === 'POST' && path === '/messages/send-message') {
      const message: StoredMessage = { ...body, id: this.messages.length + 1, timestamp: new Date().toISOString() };
      this.messages.push(message);
      return json(message);
    }
    if (method === 'GET' && (m = path.match(/^\/messages\/recent\/([^/]+)$/))) {
      const user = m[1];
      return json(this.messages.filter((x) => x.sender === user || x.receiver === user));
    }
    return status(404);
  };
}

const view = (k: StoredKey) => ({
  userId: k.userId,
  publicKey: k.publicKey,
  algorithm: k.algorithm,
  pendingClaim: k.escrowedPrivateKey !== null,
});

const json = (data: unknown, code = 200) =>
  new Response(JSON.stringify(data), { status: code, headers: { 'Content-Type': 'application/json' } });

const status = (code: number) => new Response(null, { status: code });

export { providerFor };
