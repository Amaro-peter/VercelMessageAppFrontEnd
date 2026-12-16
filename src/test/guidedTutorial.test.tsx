import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import GuidedTutorial from '../tutorial/GuidedTutorial';
import type { TutorialProgress } from '../tutorial/tutorialSteps';

const start: TutorialProgress = {
  panelOpen: false,
  algorithmChosen: false,
  algorithmConfirmed: false,
  cryptoInitialized: false,
  keySeen: false,
  messageSent: false,
};

describe('guided tutorial', () => {
  it('starts at step 1: open the E2E panel, with why', () => {
    render(<GuidedTutorial progress={start} />);

    expect(screen.getByText('Passo 1 de 6')).toBeInTheDocument();
    expect(screen.getByText('Abra o Painel E2E')).toBeInTheDocument();
    expect(screen.getByText('Ali você configura a criptografia pós-quântica desta conversa.')).toBeInTheDocument();
  });

  it.each([
    [{ panelOpen: true }, 'Passo 2 de 6', 'Escolha o algoritmo ML-KEM',
      '512, 768 ou 1024: quanto maior, mais segurança e chaves maiores. User A e User B precisam escolher o mesmo.'],
    [{ panelOpen: true, algorithmChosen: true }, 'Passo 3 de 6', 'Clique em Confirmar Algoritmo',
      'O algoritmo fica fixo durante esta sessão.'],
    [{ algorithmConfirmed: true }, 'Passo 4 de 6', 'Clique em Inicializar Criptografia',
      'Seu par de chaves ML-KEM é preparado neste navegador e sua chave pública é publicada no servidor.'],
    [{ algorithmConfirmed: true, cryptoInitialized: true }, 'Passo 5 de 6', 'Conheça sua chave pública',
      'Ela é o cadeado que você distribui: o outro usuário a usa para trancar mensagens que só você abre.'],
    [{ algorithmConfirmed: true, cryptoInitialized: true, keySeen: true }, 'Passo 6 de 6', 'Escreva e envie uma mensagem',
      'Ela é cifrada com a chave pública do outro usuário (ML-KEM + AES-GCM) antes de sair do navegador.'],
  ])('advances with the chat state %o to %s', (state, counter, title, why) => {
    render(<GuidedTutorial progress={{ ...start, ...state }} />);

    expect(screen.getByText(counter)).toBeInTheDocument();
    expect(screen.getByText(title)).toBeInTheDocument();
    expect(screen.getByText(why)).toBeInTheDocument();
  });

  it('congratulates once an encrypted message was sent', () => {
    render(<GuidedTutorial progress={{ ...start, algorithmConfirmed: true, cryptoInitialized: true, messageSent: true }} />);

    expect(screen.getByText('Pronto! Sua mensagem foi enviada com criptografia pós-quântica.')).toBeInTheDocument();
    expect(screen.queryByText(/Passo \d de 6/)).not.toBeInTheDocument();
  });

  it('goes back to step 1 if the panel is closed before the algorithm is confirmed', () => {
    render(<GuidedTutorial progress={{ ...start, panelOpen: false, algorithmChosen: true }} />);

    expect(screen.getByText('Passo 1 de 6')).toBeInTheDocument();
  });

  it('can be skipped with "Pular tutorial"', async () => {
    render(<GuidedTutorial progress={start} />);

    await userEvent.click(screen.getByRole('button', { name: 'Pular tutorial' }));

    expect(screen.queryByText('Abra o Painel E2E')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Pular tutorial' })).not.toBeInTheDocument();
  });

  it('closes the completion card with "Fechar"', async () => {
    render(<GuidedTutorial progress={{ ...start, algorithmConfirmed: true, cryptoInitialized: true, messageSent: true }} />);

    await userEvent.click(screen.getByRole('button', { name: 'Fechar' }));

    expect(screen.queryByText(/Pronto!/)).not.toBeInTheDocument();
  });

  it.each([
    [start, 'Clique em', 'Painel E2E'],
    [{ ...start, panelOpen: true }, 'Escolha na lista', 'CRYSTALS-KYBER (MlKem…)'],
    [{ ...start, panelOpen: true, algorithmChosen: true }, 'Clique em', 'Confirmar Algoritmo'],
    [{ ...start, algorithmConfirmed: true }, 'Clique em', 'Inicializar Criptografia'],
    [{ ...start, algorithmConfirmed: true, cryptoInitialized: true, keySeen: true }, 'Digite sua mensagem e clique em', 'Enviar (E2E)'],
  ])('shows a preview of the control to use (%#)', (progress, instruction, control) => {
    render(<GuidedTutorial progress={progress} />);

    expect(screen.getByText(instruction)).toBeInTheDocument();
    expect(screen.getByText(control)).toBeInTheDocument();
  });

  it('at the key step, "Entendi" tells the chat the user has seen their public key', async () => {
    const onKeySeen = vi.fn();
    render(<GuidedTutorial progress={{ ...start, algorithmConfirmed: true, cryptoInitialized: true }} onKeySeen={onKeySeen} />);

    expect(screen.getByText('Dê uma olhada no cartão da sua chave e clique em')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Entendi' }));

    expect(onKeySeen).toHaveBeenCalledOnce();
  });
});
