export interface Box {
  top: number;
  left: number;
  width: number;
  height: number;
}

export interface BalloonPlacement {
  top: number;
  left: number;
  /** Side of the target the balloon sits on; 'docked' when it fits on neither side (tall target). */
  side: 'below' | 'above' | 'docked';
  /** Horizontal position of the arrow inside the balloon, in px. */
  arrowLeft: number;
}

const GAP = 16;
const MARGIN = 12;
const ARROW_INSET = 22;

const clamp = (value: number, min: number, max: number) => Math.min(Math.max(value, min), Math.max(min, max));

/** Puts the balloon below the target when it fits (else above), centered on it and kept on screen. */
export const placeBalloon = (target: Box, balloon: { width: number; height: number }, viewport: { width: number; height: number }): BalloonPlacement => {
  const spaceBelow = viewport.height - (target.top + target.height);
  const spaceAbove = target.top;
  const needed = balloon.height + GAP + MARGIN;

  // A target taller than the screen leaves no room on either side: dock at the bottom so the
  // start of the target (where its title is) stays visible.
  if (spaceBelow < needed && spaceAbove < needed) {
    const left = clamp((viewport.width - balloon.width) / 2, MARGIN, viewport.width - balloon.width - MARGIN);
    return { top: viewport.height - balloon.height - MARGIN, left, side: 'docked', arrowLeft: 0 };
  }

  const side = spaceBelow >= needed || spaceBelow >= spaceAbove ? 'below' : 'above';

  const rawTop = side === 'below' ? target.top + target.height + GAP : target.top - GAP - balloon.height;
  const top = clamp(rawTop, MARGIN, viewport.height - balloon.height - MARGIN);

  const targetCenter = target.left + target.width / 2;
  const left = clamp(targetCenter - balloon.width / 2, MARGIN, viewport.width - balloon.width - MARGIN);
  const arrowLeft = clamp(targetCenter - left, ARROW_INSET, balloon.width - ARROW_INSET);

  return { top, left, side, arrowLeft };
};

/** Of the elements marked for the step, the largest one on screen is the one to point at. */
export const pickTarget = (elements: Element[]): Element | null => {
  let best: Element | null = null;
  let bestArea = 0;
  for (const element of elements) {
    const rect = element.getBoundingClientRect();
    const area = rect.width * rect.height;
    if (area > bestArea) {
      best = element;
      bestArea = area;
    }
  }
  return best;
};
