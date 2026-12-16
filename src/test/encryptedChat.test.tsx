import { describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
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
  }, 30000);
});

