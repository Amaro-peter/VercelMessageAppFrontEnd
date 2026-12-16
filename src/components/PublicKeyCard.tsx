import type { HTMLAttributes } from 'react';
import './publicKeyCard.css';

interface PublicKeyCardProps extends HTMLAttributes<HTMLElement> {
  /** The user's public key, base64 (as published to the server). */
  publicKey: string;
  /** ML-KEM parameter set: 512, 768 or 1024. */
  level: number;
}

const decode = (base64: string): Uint8Array => Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));

const PublicKeyCard = ({ publicKey, level, className, ...rest }: PublicKeyCardProps) => {
  const bytes = decode(publicKey);

  return (
    <section className={`key-card${className ? ` ${className}` : ''}`} aria-label="Sua chave pública" {...rest}>
      <div className="key-card__head">
        <h3 className="key-card__title">Prazer, sua chave pública!</h3>
        <span className="key-card__badge">ML-KEM-{level}</span>
      </div>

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
