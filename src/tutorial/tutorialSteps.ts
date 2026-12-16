export interface TutorialProgress {
  panelOpen: boolean;
  algorithmChosen: boolean;
  algorithmConfirmed: boolean;
  cryptoInitialized: boolean;
  /** The user clicked 'Entendi' on the public key step. */
  keySeen: boolean;
  messageSent: boolean;
}

/** The chat element a step asks the user to use. */
export type TutorialTarget = 'panel-button' | 'algorithm-select' | 'confirm-button' | 'initialize-button' | 'public-key-card' | 'message-input';

/** How the preview of the control looks, so it resembles the real one on screen. */
export type ControlLook = 'warning' | 'success' | 'select';

export interface TutorialStep {
  number: number;
  title: string;
  why: string;
  target: TutorialTarget;
  /** What to do with the control, shown next to its preview. */
  instruction: string;
  /** Preview of the on-screen control to use; absent when the step is acknowledged in the balloon itself. */
  control?: { label: string; look: ControlLook };
  /** The step has no on-screen action: the balloon offers 'Entendi'. */
  acknowledge?: boolean;
}

/** id of the current step's explanation, used as the target's accessible description. */
export const TUTORIAL_WHY_ID = 'tutorial-why';

export const TUTORIAL_STEPS: TutorialStep[] = [
  {
    number: 1,
    title: 'Abra o Painel E2E',
    why: 'Ali você configura a criptografia pós-quântica desta conversa.',
    target: 'panel-button',
    instruction: 'Clique em',
    control: { label: 'Painel E2E', look: 'warning' },
  },
  {
    number: 2,
    title: 'Escolha o algoritmo ML-KEM',
    why: '512, 768 ou 1024: quanto maior, mais segurança e chaves maiores. User A e User B precisam escolher o mesmo.',
    target: 'algorithm-select',
    instruction: 'Escolha na lista',
    control: { label: 'CRYSTALS-KYBER (MlKem…)', look: 'select' },
  },
  {
    number: 3,
    title: 'Clique em Confirmar Algoritmo',
    why: 'O algoritmo fica fixo durante esta sessão.',
    target: 'confirm-button',
    instruction: 'Clique em',
    control: { label: 'Confirmar Algoritmo', look: 'warning' },
  },
  {
    number: 4,
    title: 'Clique em Inicializar Criptografia',
    why: 'Seu par de chaves ML-KEM é preparado neste navegador e sua chave pública é publicada no servidor.',
    target: 'initialize-button',
    instruction: 'Clique em',
    control: { label: 'Inicializar Criptografia', look: 'success' },
  },
  {
    number: 5,
    title: 'Conheça sua chave pública',
    why: 'Ela é o cadeado que você distribui: o outro usuário a usa para trancar mensagens que só você abre.',
    target: 'public-key-card',
    instruction: 'Dê uma olhada no cartão da sua chave e clique em',
    acknowledge: true,
  },
  {
    number: 6,
    title: 'Escreva e envie uma mensagem',
    why: 'Ela é cifrada com a chave pública do outro usuário (ML-KEM + AES-GCM) antes de sair do navegador.',
    target: 'message-input',
    instruction: 'Digite sua mensagem e clique em',
    control: { label: 'Enviar (E2E)', look: 'success' },
  },
];

/** Current step (1-6) for the chat's state, or null once a message was sent. */
export const currentTutorialStep = (p: TutorialProgress): TutorialStep | null => {
  if (p.messageSent) return null;
  if (p.cryptoInitialized) return p.keySeen ? TUTORIAL_STEPS[5] : TUTORIAL_STEPS[4];
  if (p.algorithmConfirmed) return TUTORIAL_STEPS[3];
  // Choosing and confirming happen inside the panel: if it is closed, reopen it first.
  if (!p.panelOpen) return TUTORIAL_STEPS[0];
  return p.algorithmChosen ? TUTORIAL_STEPS[2] : TUTORIAL_STEPS[1];
};
