import { useNavigate } from 'react-router-dom';
import useSession from '../hooks/useSession';
import './welcome.css';

const IDENTITIES = [
  { letter: 'A', username: 'userA@gmail.com' },
  { letter: 'B', username: 'userB@gmail.com' },
];

const WelcomePage = () => {
  const { selectUser } = useSession();
  const navigate = useNavigate();

  const start = (username: string) => {
    selectUser(username);
    navigate('/messages');
  };

  return (
    <main className="welcome">
      <section className="welcome__card">
        <h1 className="welcome__title">
          Bem-vindo ao app de mensagens de criptografia pós-quântica.
        </h1>
        <p className="welcome__lead">Comece a sua experiência.</p>
        <div className="welcome__choices">
          {IDENTITIES.map(({ letter, username }) => (
            <button
              key={letter}
              type="button"
              className="welcome__choice"
              onClick={() => start(username)}
            >
              <span className="welcome__badge" aria-hidden="true">{letter}</span>
              <span className="welcome__choice-label">Começar como User {letter}</span>
            </button>
          ))}
        </div>
      </section>
    </main>
  );
};

export default WelcomePage;
