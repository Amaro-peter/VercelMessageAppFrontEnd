import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { currentTutorialStep, TUTORIAL_STEPS, TUTORIAL_WHY_ID, type TutorialProgress, type TutorialTarget } from './tutorialSteps';
import { pickTarget, placeBalloon, type Box } from './placement';
import './tutorial.css';

interface GuidedTutorialProps {
  progress: TutorialProgress;
  onDismiss?: () => void;
  /** The user acknowledged the public key step. */
  onKeySeen?: () => void;
}

const SPOT_PADDING = 6;

const sameBox = (a: Box | null, b: Box | null) =>
  a === b || (!!a && !!b && a.top === b.top && a.left === b.left && a.width === b.width && a.height === b.height);

/** Tracks the on-screen box of the element the current step points at (null when there is none). */
const useTargetBox = (target: TutorialTarget | null) => {
  const [box, setBox] = useState<Box | null>(null);
  const scrolledFor = useRef<TutorialTarget | null>(null);

  useLayoutEffect(() => {
    if (!target) {
      setBox(null);
      return;
    }
    let frame = 0;
    const measure = () => {
      frame = 0;
      const spot = document.querySelectorAll(`[data-tutorial-spot="${target}"]`);
      const marked = spot.length ? spot : document.querySelectorAll(`[data-tutorial-target="${target}"]`);
      const element = pickTarget(Array.from(marked));
      const rect = element?.getBoundingClientRect();
      const next = rect && rect.width > 0 ? { top: rect.top, left: rect.left, width: rect.width, height: rect.height } : null;
      setBox((prev) => (sameBox(prev, next) ? prev : next));
      // Bring the control into view once per step, so the user sees what to use.
      if (element && next && scrolledFor.current !== target) {
        scrolledFor.current = target;
        if (next.top < 0 || next.top + next.height > window.innerHeight) {
          const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
          element.scrollIntoView({ block: 'center', behavior: reduce ? 'auto' : 'smooth' });
        }
      }
    };
    const schedule = () => {
      if (!frame) frame = requestAnimationFrame(measure);
    };
    measure();
    const observer = new MutationObserver(schedule);
    observer.observe(document.body, { childList: true, subtree: true, attributes: true });
    window.addEventListener('resize', schedule);
    window.addEventListener('scroll', schedule, true);
    return () => {
      if (frame) cancelAnimationFrame(frame);
      observer.disconnect();
      window.removeEventListener('resize', schedule);
      window.removeEventListener('scroll', schedule, true);
    };
  }, [target]);

  return box;
};

const GuidedTutorial = ({ progress, onDismiss, onKeySeen }: GuidedTutorialProps) => {
  const [dismissed, setDismissed] = useState(false);
  const step = dismissed ? null : currentTutorialStep(progress);
  const box = useTargetBox(step?.target ?? null);
  const balloonRef = useRef<HTMLDivElement>(null);
  const [balloonSize, setBalloonSize] = useState({ width: 340, height: 220 });

  const measureBalloon = useCallback(() => {
    const el = balloonRef.current;
    if (!el) return;
    const { width, height } = el.getBoundingClientRect();
    if (width > 0 && (width !== balloonSize.width || height !== balloonSize.height)) {
      setBalloonSize({ width, height });
    }
  }, [balloonSize]);
  useLayoutEffect(measureBalloon);

  const dismiss = () => {
    setDismissed(true);
    onDismiss?.();
  };

  if (dismissed) return null;

  const viewport = { width: window.innerWidth, height: window.innerHeight };
  const placement = box ? placeBalloon(box, balloonSize, viewport) : null;
  const balloonStyle = placement
    ? { top: placement.top, left: placement.left }
    : undefined;

  return createPortal(
    <>
      {box && step && (
        <div
          className="tour-spot"
          aria-hidden="true"
          style={{
            top: box.top - SPOT_PADDING,
            left: box.left - SPOT_PADDING,
            width: box.width + SPOT_PADDING * 2,
            height: box.height + SPOT_PADDING * 2,
          }}
        />
      )}
      <div
        ref={balloonRef}
        className={`tour-balloon${placement ? ` tour-balloon--${placement.side}` : ' tour-balloon--floating'}`}
        style={balloonStyle}
        role="dialog"
        aria-label="Tutorial guiado"
      >
        {placement && placement.side !== 'docked' && (
          <span className="tour-balloon__arrow" style={{ left: placement.arrowLeft }} aria-hidden="true" />
        )}
        {step ? (
          <>
            <div className="tour-balloon__progress">
              <span>Passo {step.number} de {TUTORIAL_STEPS.length}</span>
              <span className="tour-dots" aria-hidden="true">
                {TUTORIAL_STEPS.map((s) => (
                  <span
                    key={s.number}
                    className={`tour-dot${s.number < step.number ? ' tour-dot--done' : ''}${s.number === step.number ? ' tour-dot--current' : ''}`}
                  />
                ))}
              </span>
            </div>
            <h2 className="tour-balloon__title">{step.title}</h2>
            <p id={TUTORIAL_WHY_ID} className="tour-balloon__why">{step.why}</p>
            <div className="tour-balloon__action">
              <span>{step.instruction}</span>
              {step.control && (
                <span className={`tour-control tour-control--${step.control.look}`}>{step.control.label}</span>
              )}
              {step.acknowledge && (
                <button type="button" className="tour-balloon__ack" onClick={onKeySeen}>Entendi</button>
              )}
            </div>
            <button type="button" className="tour-balloon__skip" onClick={dismiss}>
              Pular tutorial
            </button>
          </>
        ) : (
          <>
            <p className="tour-balloon__title tour-balloon__title--done">
              Pronto! Sua mensagem foi enviada com criptografia pós-quântica.
            </p>
            <button type="button" className="tour-balloon__close" onClick={dismiss}>
              Fechar
            </button>
          </>
        )}
      </div>
    </>,
    document.body,
  );
};

export default GuidedTutorial;
