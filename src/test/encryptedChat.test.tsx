import { describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { routes } from '../routes/router';
import { FakeBackend, providerFor } from './fakeBackend';

const KYBER768 = 'CRYSTALS-KYBER (MlKem768) + AES-GCM';

describe('encrypted chat guided by the tutorial (real ML-KEM, backend faked at HTTP level)', () => {
  it('User A follows the 6 steps and sends a message only User B can decrypt', async () => {
    const backend = new FakeBackend();
    vi.stubGlobal('fetch', vi.fn(backend.fetch));
    vi.stubGlobal('alert', vi.fn());
    const user = userEvent.setup();
    render(<RouterProvider router={createMemoryRouter(routes, { initialEntries: ['/'] })} />);

    await user.click(screen.getByRole('button', { name: 'Começar como User A' }));

    expect(await screen.findByText('Passo 1 de 6')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Painel E2E' }));

    expect(screen.getByText('Passo 2 de 6')).toBeInTheDocument();
    await user.selectOptions(screen.getByRole('combobox'), 'CRYSTALS-KYBER (MlKem768)');

    expect(screen.getByText('Passo 3 de 6')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Confirmar Algoritmo' }));

    expect(screen.getByText('Passo 4 de 6')).toBeInTheDocument();
    await user.click(screen.getAllByRole('button', { name: 'Inicializar Criptografia' })[0]);

    // Step 5: the panel stays open and shows the public key card
    expect(await screen.findByText('Passo 5 de 6', {}, { timeout: 10000 })).toBeInTheDocument();
    const card = screen.getByRole('region', { name: 'Sua chave pública' });
    expect(card).toHaveAccessibleDescription(
      'Ela é o cadeado que você distribui: o outro usuário a usa para trancar mensagens que só você abre.');
    expect(within(card).getByText('Prazer, sua chave pública!')).toBeInTheDocument();
    // FIPS 203: an ML-KEM-768 encapsulation (public) key is 1184 bytes
    expect(within(card).getByText(
      '1.184 bytes de matemática de reticulados (ML-KEM-768). Uma chave clássica de curva elíptica (X25519) tem só 32.'))
      .toBeInTheDocument();
    expect(within(card).getByText('Pode mostrar para o mundo todo: ela só tranca, não destranca.')).toBeInTheDocument();
    expect(within(card).queryByRole('img')).not.toBeInTheDocument();
    expect(within(card).getByLabelText('Chave completa (base64)').textContent).toBe(backend.keys.get('userA@gmail.com')?.publicKey);
    await user.click(screen.getByRole('button', { name: 'Entendi' }));

    expect(screen.getByText('Passo 6 de 6')).toBeInTheDocument();
    const input = screen.getByPlaceholderText(/Digite sua mensagem/);
    expect(input).toHaveAccessibleDescription(
      'Ela é cifrada com a chave pública do outro usuário (ML-KEM + AES-GCM) antes de sair do navegador.');
    await user.type(input, 'Olá B, mensagem pós-quântica');
    await user.click(screen.getByRole('button', { name: /Enviar \(E2E\)/ }));

    expect(await screen.findByText('Pronto! Sua mensagem foi enviada com criptografia pós-quântica.', {}, { timeout: 10000 }))
      .toBeInTheDocument();

    // A published an ML-KEM-768 key; B (never logged in) got a server-provisioned one.
    expect(backend.keys.get('userA@gmail.com')?.algorithm).toBe(KYBER768);
    expect(backend.keys.get('userB@gmail.com')?.algorithm).toBe(KYBER768);

    // The backend only ever saw ciphertext, and B's private key decrypts it.
    expect(backend.messages).toHaveLength(1);
    const [stored] = backend.messages;
    expect(stored).toMatchObject({ sender: 'userA@gmail.com', receiver: 'userB@gmail.com', content: '[ENCRYPTED]', encrypted: true });
    expect(JSON.stringify(stored)).not.toContain('mensagem pós-quântica');
    const provider = providerFor(KYBER768)!;
    const bPrivateKey = provider.importPrivateKey(backend.generatedPrivateKeys.get('userB@gmail.com')!);
    expect(await provider.decrypt(stored.encryptedData!, bPrivateKey)).toBe('Olá B, mensagem pós-quântica');
  }, 30000);

  it('replaces a key stored for another ML-KEM variant instead of publishing it under the chosen one', async () => {
    // This browser already holds an ML-KEM-512 pair for User A (e.g. from an earlier session).
    const kyber512 = providerFor('CRYSTALS-KYBER (MlKem512) + AES-GCM')!;
    const old = await kyber512.generateKeyPair();
    localStorage.setItem('e2e_keys_userA@gmail.com', JSON.stringify({
      publicKey: kyber512.exportPublicKey(old.publicKey),
      privateKey: kyber512.exportPrivateKey(old.privateKey),
      algorithm: kyber512.getAlgorithmName(),
      createdAt: new Date().toISOString(),
      userId: 'userA@gmail.com',
    }));
    const backend = new FakeBackend();
    // B wrote to A while A's key was still the old ML-KEM-512 one.
    backend.messages.push({
      id: 1, sender: 'userB@gmail.com', receiver: 'userA@gmail.com', content: '[ENCRYPTED]',
      timestamp: new Date().toISOString(), encrypted: true,
      encryptedData: await kyber512.encrypt('Mensagem para a chave antiga', old.publicKey),
    });
    vi.stubGlobal('fetch', vi.fn(backend.fetch));
    vi.stubGlobal('alert', vi.fn());
    const user = userEvent.setup();
    render(<RouterProvider router={createMemoryRouter(routes, { initialEntries: ['/'] })} />);

    await user.click(screen.getByRole('button', { name: 'Começar como User A' }));
    await user.click(await screen.findByRole('button', { name: 'Painel E2E' }));
    await user.selectOptions(screen.getByRole('combobox'), 'CRYSTALS-KYBER (MlKem768)');
    await user.click(screen.getByRole('button', { name: 'Confirmar Algoritmo' }));
    await user.click(screen.getAllByRole('button', { name: 'Inicializar Criptografia' })[0]);
    expect(await screen.findByText('Passo 5 de 6', {}, { timeout: 10000 })).toBeInTheDocument();

    // The published key really is ML-KEM-768: FIPS 203 fixes its size at 1184 bytes.
    const published = backend.keys.get('userA@gmail.com')!;
    expect(published.algorithm).toBe(KYBER768);
    expect(atob(published.publicKey)).toHaveLength(1184);
    // ...and it pairs with the private key this browser now keeps: B can write to A.
    const stored = JSON.parse(localStorage.getItem('e2e_keys_userA@gmail.com')!);
    expect(stored.algorithm).toBe(KYBER768);
    const kyber768 = providerFor(KYBER768)!;
    const toA = await kyber768.encrypt('Oi A, de B', kyber768.importPublicKey(published.publicKey));
    expect(await kyber768.decrypt(toA, kyber768.importPrivateKey(stored.privateKey))).toBe('Oi A, de B');

    // The old pair stays in this browser's key ring, so the message sent to it is still readable.
    expect(await screen.findByText('Mensagem para a chave antiga', {}, { timeout: 20000 })).toBeInTheDocument();
  }, 30000);

  it('A (ML-KEM-512) and B (ML-KEM-1024) talk: each message uses the recipient key\'s algorithm', async () => {
    const backend = new FakeBackend();
    vi.stubGlobal('fetch', vi.fn(backend.fetch));
    vi.stubGlobal('alert', vi.fn());
    const user = userEvent.setup();
    render(<RouterProvider router={createMemoryRouter(routes, { initialEntries: ['/'] })} />);

    const startAs = async (who: string, option: string) => {
      await user.click(await screen.findByRole('button', { name: `Começar como ${who}` }));
      await user.click(await screen.findByRole('button', { name: 'Painel E2E' }));
      await user.selectOptions(screen.getByRole('combobox'), option);
      await user.click(screen.getByRole('button', { name: 'Confirmar Algoritmo' }));
      await user.click(screen.getAllByRole('button', { name: 'Inicializar Criptografia' })[0]);
      await screen.findByText('Passo 5 de 6', {}, { timeout: 10000 });
      await user.click(screen.getByRole('button', { name: 'Entendi' }));
    };
    const send = async (text: string) => {
      await user.type(screen.getByPlaceholderText(/Digite sua mensagem/), text);
      await user.click(screen.getByRole('button', { name: /Enviar \(E2E\)/ }));
      await screen.findByText('Pronto! Sua mensagem foi enviada com criptografia pós-quântica.', {}, { timeout: 10000 });
    };

    await startAs('User A', 'CRYSTALS-KYBER (MlKem512)');
    await send('Oi B, daqui é o 512');
    await user.click(screen.getByRole('button', { name: 'Sair' }));

    // B chose 1024 although a 512 key was waiting for them: no error, the waiting message is readable.
    await startAs('User B', 'CRYSTALS-KYBER (MlKem1024)');
    expect(await screen.findByText('Oi B, daqui é o 512', {}, { timeout: 20000 })).toBeInTheDocument();
    expect(screen.queryByText(/Há mensagens pendentes/)).not.toBeInTheDocument();
    await send('Oi A, aqui é o 1024');

    // B's published key is a real ML-KEM-1024 key (FIPS 203: 1568 bytes).
    const bKey = backend.keys.get('userB@gmail.com')!;
    expect(bKey.algorithm).toBe('CRYSTALS-KYBER (MlKem1024) + AES-GCM');
    expect(atob(bKey.publicKey)).toHaveLength(1568);

    // B's reply was locked with A's key (512), and A's key (escrowed by "Sair") opens it.
    const reply = backend.messages.find((m) => m.sender === 'userB@gmail.com')!;
    expect(reply).toMatchObject({ encrypted: true, content: '[ENCRYPTED]' });
    expect(reply.encryptedData!.algorithm).toBe('CRYSTALS-KYBER (MlKem512) + AES-GCM');
    const kyber512 = providerFor('CRYSTALS-KYBER (MlKem512) + AES-GCM')!;
    const aPrivate = kyber512.importPrivateKey(backend.keys.get('userA@gmail.com')!.escrowedPrivateKey!);
    expect(await kyber512.decrypt(reply.encryptedData!, aPrivate)).toBe('Oi A, aqui é o 1024');
  }, 60000);

  it('your own sent messages stay readable after a reload, and show a note in another browser', async () => {
    const backend = new FakeBackend();
    vi.stubGlobal('fetch', vi.fn(backend.fetch));
    vi.stubGlobal('alert', vi.fn());
    const user = userEvent.setup();
    const openChat = (path: string) =>
      render(<RouterProvider router={createMemoryRouter(routes, { initialEntries: [path] })} />);
    const setUp = async () => {
      await user.click(await screen.findByRole('button', { name: 'Painel E2E' }));
      await user.selectOptions(screen.getByRole('combobox'), 'CRYSTALS-KYBER (MlKem768)');
      await user.click(screen.getByRole('button', { name: 'Confirmar Algoritmo' }));
      await user.click(screen.getAllByRole('button', { name: 'Inicializar Criptografia' })[0]);
      await screen.findByText('Passo 5 de 6', {}, { timeout: 10000 });
    };

    openChat('/');
    await user.click(screen.getByRole('button', { name: 'Começar como User A' }));
    await setUp();
    await user.click(screen.getByRole('button', { name: 'Entendi' }));
    await user.type(screen.getByPlaceholderText(/Digite sua mensagem/), 'Minha mensagem cifrada');
    await user.click(screen.getByRole('button', { name: /Enviar \(E2E\)/ }));
    await screen.findByText('Pronto! Sua mensagem foi enviada com criptografia pós-quântica.', {}, { timeout: 10000 });

    // Reload the page in the same browser.
    cleanup();
    openChat('/messages');
    await setUp();
    expect(await screen.findByText('Minha mensagem cifrada', {}, { timeout: 20000 })).toBeInTheDocument();
    expect(screen.queryByText(/Erro ao recuperar/)).not.toBeInTheDocument();

    // Another browser: same user, nothing stored locally.
    cleanup();
    localStorage.clear();
    localStorage.setItem('user', JSON.stringify({ username: 'userA@gmail.com' }));
    openChat('/messages');
    await setUp();
    expect(await screen.findByText('🔒 Enviada com criptografia — só User B consegue ler', {}, { timeout: 20000 }))
      .toBeInTheDocument();
    expect(screen.queryByText('Minha mensagem cifrada')).not.toBeInTheDocument();
    expect(screen.queryByText(/Erro ao recuperar|Conteúdo original não disponível/)).not.toBeInTheDocument();
  }, 90000);
});

