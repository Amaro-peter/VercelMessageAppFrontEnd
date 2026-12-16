import { useState } from 'react';
import { currentTutorialStep, TUTORIAL_STEPS, TUTORIAL_WHY_ID, type TutorialProgress } from './tutorialSteps';

interface GuidedTutorialProps {
  progress: TutorialProgress;
  onDismiss?: () => void;
}

const GuidedTutorial = ({ progress, onDismiss }: GuidedTutorialProps) => {
  const [skipped, setSkipped] = useState(false);
  const dismiss = () => {
    setSkipped(true);
    onDismiss?.();
  };
  const step = currentTutorialStep(progress);

  if (skipped) return null;

  return (
    <div
      className="card shadow position-fixed border-primary"
      style={{ right: 16, bottom: 120, maxWidth: 340, zIndex: 1050 }}
      role="dialog"
      aria-label="Tutorial guiado"
    >
      <div className="card-body">
        {step ? (
          <>
            <small className="text-muted">Passo {step.number} de {TUTORIAL_STEPS.length}</small>
            <h6 className="mt-1">{step.title}</h6>
            <p id={TUTORIAL_WHY_ID} className="small mb-2">{step.why}</p>
            <button type="button" className="btn btn-link btn-sm p-0" onClick={dismiss}>
              Pular tutorial
            </button>
          </>
        ) : (
          <>
            <p className="mb-2">Pronto! Sua mensagem foi enviada com criptografia pós-quântica.</p>
            <button type="button" className="btn btn-success btn-sm" onClick={dismiss}>
              Fechar
            </button>
          </>
        )}
      </div>
    </div>
  );
};

export default GuidedTutorial;
