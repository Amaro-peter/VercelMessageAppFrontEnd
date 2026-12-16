import { useNavigate } from 'react-router-dom';
import useSession from '../hooks/useSession';

const WelcomePage = () => {
  const { selectUser } = useSession();
  const navigate = useNavigate();

  const start = (username: string) => {
    selectUser(username);
    navigate('/messages');
  };

  return (
    <div className="container-fluid vh-100 d-flex align-items-center justify-content-center bg-light">
      <div className="card shadow text-center p-4" style={{ maxWidth: 480 }}>
        <div className="card-body">
          <p className="lead mb-4">
            Bem-vindo ao app de mensagens de criptografia pós-quântica. Comece a sua experiência.
          </p>
          <div className="d-grid gap-2">
            <button type="button" className="btn btn-primary btn-lg" onClick={() => start('userA@gmail.com')}>Começar como User A</button>
            <button type="button" className="btn btn-outline-primary btn-lg" onClick={() => start('userB@gmail.com')}>Começar como User B</button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default WelcomePage;
