import type { HTMLAttributes } from 'react';
import './publicKeyCard.css';

interface PublicKeyCardProps extends HTMLAttributes<HTMLElement> {
  /** The user's public key, base64 (as published to the server). */
  publicKey: string;
  /** ML-KEM parameter set: 512, 768 or 1024. */
  level: number;
}

const COLUMNS = 24;
const ROWS = 8;
const CELL = 12;

const decode = (base64: string): Uint8Array => Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));

/** One value per lattice point; every byte of the key influences the drawing. */
const latticeValues = (bytes: Uint8Array): number[] => {
  const cells = COLUMNS * ROWS;
  const values = new Array<number>(cells).fill(0);
  bytes.forEach((byte, i) => {
    values[i % cells] ^= byte;
  });
  return values;
};

const DOT_STYLES = [
  { r: 1.6, fill: '#c9d5ee' },
  { r: 2.4, fill: '#8fb3f5' },
  { r: 3.2, fill: '#0d6efd' },
  { r: 3.8, fill: '#ffc107' },
];

const PublicKeyCard = ({ publicKey, level, className, ...rest }: PublicKeyCardProps) => {
  const bytes = decode(publicKey);
  const values = latticeValues(bytes);

  return (
    <section className={`key-card${className ? ` ${className}` : ''}`} aria-label="Sua chave pública" {...rest}>
      <div className="key-card__head">
        <h3 className="key-card__title">Prazer, sua chave pública!</h3>
        <span className="key-card__badge">ML-KEM-{level}</span>
      </div>

      <svg
        className="key-card__art"
        viewBox={`0 0 ${COLUMNS * CELL} ${ROWS * CELL}`}
        role="img"
        aria-label="Arte em reticulado desenhada com os bytes da sua chave"
      >
        {values.map((value, i) => {
          const dot = DOT_STYLES[value >> 6];
          return (
            <circle
              key={i}
              cx={(i % COLUMNS) * CELL + CELL / 2}
              cy={Math.floor(i / COLUMNS) * CELL + CELL / 2}
              r={dot.r}
              fill={dot.fill}
            />
          );
        })}
      </svg>

      <ul className="key-card__facts">
        <li>{`${bytes.length.toLocaleString('pt-BR')} bytes de matemática de reticulados (ML-KEM-${level}). Uma chave clássica de curva elíptica (X25519) tem só 32.`}</li>
        <li>Pode mostrar para o mundo todo: ela só tranca, não destranca.</li>
      </ul>

      <div className="key-card__full-label" id="key-card-full-label">Chave completa (base64)</div>
      <pre className="key-card__full" tabIndex={0} aria-labelledby="key-card-full-label">{publicKey}</pre>
    </section>
  );
};

export default PublicKeyCard;
