import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { routes } from '../routes/router';

const WELCOME = 'Bem-vindo ao app de mensagens de criptografia pós-quântica.';
const WELCOME_CTA = 'Comece a sua experiência.';

function openAt(path: string) {
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  render(<RouterProvider router={router} />);
  return router;
}

describe('welcome → chat flow', () => {
  it('opening the site shows the welcome message and a start button for each user', () => {
    openAt('/');

    expect(screen.getByRole('heading', { level: 1, name: WELCOME })).toBeInTheDocument();
    expect(screen.getByText(WELCOME_CTA)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Começar como User A' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Começar como User B' })).toBeInTheDocument();
  });

  it.each([
    ['Começar como User A', 'Chat com User B', 'userA@gmail.com'],
    ['Começar como User B', 'Chat com User A', 'userB@gmail.com'],
  ])('"%s" opens the chat with the other user', async (button, chatTitle, me) => {
    const router = openAt('/');

    await userEvent.click(screen.getByRole('button', { name: button }));

    expect(router.state.location.pathname).toBe('/messages');
    expect(await screen.findByRole('heading', { name: new RegExp(chatTitle) })).toBeInTheDocument();
    expect(screen.getByText(new RegExp(me))).toBeInTheDocument();
  });

  it('shows the welcome screen on every visit, even after a user was chosen before', () => {
    localStorage.setItem('user', JSON.stringify({ username: 'userA@gmail.com' }));

    const router = openAt('/');

    expect(router.state.location.pathname).toBe('/');
    expect(screen.getByRole('heading', { name: WELCOME })).toBeInTheDocument();
  });

  it('sends a visitor who has not chosen a user back to the welcome screen', async () => {
    const router = openAt('/messages');

    expect(await screen.findByRole('heading', { name: WELCOME })).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/');
  });

  it('keeps the chosen user in the chat when the chat page is reloaded', async () => {
    localStorage.setItem('user', JSON.stringify({ username: 'userB@gmail.com' }));

    openAt('/messages');

    expect(await screen.findByRole('heading', { name: /Chat com User A/ })).toBeInTheDocument();
  });

  it('opens the chat with the guided tutorial at step 1 instead of the old setup modal', async () => {
    openAt('/');
    await userEvent.click(screen.getByRole('button', { name: 'Começar como User A' }));

    expect(await screen.findByText('Passo 1 de 6')).toBeInTheDocument();
    // the old modal and auto-opened panel appeared after 500 ms
    await new Promise((resolve) => setTimeout(resolve, 700));
    expect(screen.queryByText(/Antes de começar a conversar/)).not.toBeInTheDocument();
    expect(screen.getByText('Passo 1 de 6')).toBeInTheDocument();
    expect(screen.getByText('Abra o Painel E2E')).toBeInTheDocument();
  });

  it('points at the element each step needs, and stops pointing when skipped', async () => {
    openAt('/');
    await userEvent.click(screen.getByRole('button', { name: 'Começar como User B' }));

    const panelButton = await screen.findByRole('button', { name: 'Painel E2E' });
    expect(panelButton).toHaveAccessibleDescription('Ali você configura a criptografia pós-quântica desta conversa.');
    expect(screen.getByRole('button', { name: 'Abrir Painel E2E' }))
      .toHaveAccessibleDescription('Ali você configura a criptografia pós-quântica desta conversa.');

    await userEvent.click(panelButton);
    expect(screen.getByRole('combobox')).toHaveAccessibleDescription(
      '512, 768 ou 1024: quanto maior, mais segurança e chaves maiores. User A e User B precisam escolher o mesmo.');

    await userEvent.click(screen.getByRole('button', { name: 'Pular tutorial' }));
    expect(screen.getByRole('combobox')).not.toHaveAccessibleDescription();
  });

  it('"Sair" returns to the welcome screen so the visitor can switch user', async () => {
    const router = openAt('/');
    await userEvent.click(screen.getByRole('button', { name: 'Começar como User A' }));

    await userEvent.click(await screen.findByRole('button', { name: 'Sair' }));

    expect(await screen.findByRole('heading', { name: WELCOME })).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/');
    await userEvent.click(screen.getByRole('button', { name: 'Começar como User B' }));
    expect(await screen.findByRole('heading', { name: /Chat com User A/ })).toBeInTheDocument();
  });
});
