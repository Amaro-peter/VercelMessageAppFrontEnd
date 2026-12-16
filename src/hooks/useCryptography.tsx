import { useState, useCallback, useEffect, useRef } from 'react';
import type { ICryptoProvider, EncryptedMessage, KeyPair } from '../e2e/interface/ICryptoProvider';
import { CryptoProviderFactory, CryptoAlgorithm } from '../e2e/factory/CryptoProviderFactory';
import { KeyManager } from '../e2e/KeyManager';
import { API_BASE } from '../config/api';

interface UseCryptographyProps {
  userId: string;
  algorithm?: CryptoAlgorithm;
  apiBaseUrl?: string;
  initializeImmediately?: boolean;
}

interface UseCryptographyReturn {
  isInitialized: boolean;
  isInitializing: boolean;
  error: string | null;
  encryptMessage: (message: string, recipientUserId: string) => Promise<EncryptedMessage>;
  decryptMessage: (encryptedMessage: EncryptedMessage) => Promise<string>;
  getPublicKey: () => string | null;
  exchangePublicKeys: (recipientUserId: string, recipientPublicKey: string) => void;
  fetchPublicKeyFromServer: (userId: string) => Promise<RecipientKey | null>;
  uploadPublicKeyToServer: (publicKey: string) => Promise<boolean>;
  regenerateKeys: () => Promise<void>;
  clearKeys: () => void;
  escrowAndClearKeys: () => Promise<boolean>;
  preloadRecipientKey: (recipientUserId: string) => Promise<boolean>;
  getCachedKeys: () => string[];
  debugKeys: () => void;
  initializeCryptography: () => Promise<void>; // NOVO: função manual de inicialização
}

/** A user's public key as published, with the algorithm it belongs to. */
interface RecipientKey {
  publicKey: string;
  algorithm: string;
}

// Armazenamento temporário para chaves públicas de outros usuários (com o algoritmo de cada uma)
const publicKeysCache = new Map<string, { key: Uint8Array; algorithm: string }>();

// Função helper para logs detalhados
const logCrypto = (action: string, data?: any) => {
  const timestamp = new Date().toISOString();
  console.log(`🔐 [${timestamp}] ${action}`, data || '');
};

export const useCryptography = ({ 
  userId, 
  algorithm = CryptoAlgorithm.CRYSTAL_KYBER_MLKEM1024,
  apiBaseUrl = `${API_BASE}/api`,
  initializeImmediately = false // MODIFICADO: padrão false
}: UseCryptographyProps): UseCryptographyReturn => {
  const [isInitialized, setIsInitialized] = useState<boolean>(false);
  const [isInitializing, setIsInitializing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  
  // Use useRef to prevent recreating these instances
  const keyManagerRef = useRef<KeyManager | null>(null);
  const cryptoProviderRef = useRef<ICryptoProvider | null>(null);
  const [userKeyPair, setUserKeyPair] = useState<KeyPair | null>(null);
  const initializationRef = useRef<boolean>(false);

  // MODIFICADO: Recriar providers quando algoritmo mudar
  useEffect(() => {
    logCrypto(`🔄 Recreando providers para algoritmo: ${algorithm}`);
    keyManagerRef.current = new KeyManager(algorithm);
    cryptoProviderRef.current = CryptoProviderFactory.createProvider(algorithm);
    
    // Limpar estado anterior se mudar algoritmo
    if (isInitialized) {
      logCrypto(`🧹 Limpando estado anterior devido à mudança de algoritmo`);
      setIsInitialized(false);
      setUserKeyPair(null);
      publicKeysCache.clear();
      initializationRef.current = false;
    }
  }, [algorithm]);

  const keyManager = keyManagerRef.current;
  const cryptoProvider = cryptoProviderRef.current;

  // Debug: Função para mostrar chaves em cache
  const debugKeys = useCallback(() => {
    logCrypto('=== DEBUG KEYS ===');
    
    // Chave do usuário atual
    if (userKeyPair && cryptoProvider) {
      try {
        const myPublicKey = cryptoProvider.exportPublicKey(userKeyPair.publicKey);
        logCrypto(`📍 Minha chave pública (${userId}):`, myPublicKey.substring(0, 50) + '...');
      } catch (err) {
        logCrypto('❌ Erro ao exportar minha chave pública:', err);
      }
    } else {
      logCrypto('❌ Nenhuma chave própria disponível');
    }

    // Chaves em cache
    logCrypto(`📦 Chaves em cache (${publicKeysCache.size}):`);
    publicKeysCache.forEach((entry, recipientId) => {
      logCrypto(`  - ${recipientId}:`, `${entry.key.length} bytes (${entry.algorithm})`);
    });

    logCrypto('==================');
  }, [userKeyPair, cryptoProvider, userId]);

  // Função para verificar se o servidor está disponível
  const checkServerAvailability = useCallback(async (): Promise<boolean> => {
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 3000);

      await fetch(`${apiBaseUrl}/health`, {
        method: 'GET',
        headers: {
          'ngrok-skip-browser-warning': 'true',
        },
        signal: controller.signal
      });
      
      clearTimeout(timeoutId);
      return true;
    } catch {
      // Try a different endpoint if health check is not available
      try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 3000);

        await fetch(`${apiBaseUrl}/users/public-key/test`, {
          method: 'GET',
          headers: {
            'ngrok-skip-browser-warning': 'true',
          },
          signal: controller.signal
        });
        
        clearTimeout(timeoutId);
        // Even 404 means server is responding
        return true;
      } catch {
        return false;
      }
    }
  }, [apiBaseUrl]);

  // Chave pública publicada de um usuário. null = ele ainda não tem chave no servidor (404);
  // erro = servidor indisponível (quem chama decide se usa uma cópia em cache).
  const fetchPublicKeyFromServer = useCallback(async (targetUserId: string): Promise<RecipientKey | null> => {
    logCrypto(`🌐 Buscando chave pública do servidor para: ${targetUserId}`);

    const serverAvailable = await checkServerAvailability();
    if (!serverAvailable) {
      throw new Error(`Servidor indisponível ao buscar a chave de ${targetUserId}`);
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch(`${apiBaseUrl}/users/public-key/${encodeURIComponent(targetUserId)}`, {
        method: 'GET',
        headers: {
          'ngrok-skip-browser-warning': 'true',
        },
        signal: controller.signal
      });

      if (response.status === 404) {
        logCrypto(`❌ Chave pública não encontrada no servidor para: ${targetUserId}`);
        return null;
      }
      if (!response.ok) {
        throw new Error(`Erro HTTP: ${response.status}`);
      }

      const data = await response.json();
      if (!data.publicKey || !data.algorithm) {
        return null;
      }
      logCrypto(`✅ Chave pública encontrada no servidor para ${targetUserId} (${data.algorithm}):`, data.publicKey.substring(0, 50) + '...');
      return { publicKey: data.publicKey, algorithm: data.algorithm };
    } finally {
      clearTimeout(timeoutId);
    }
  }, [apiBaseUrl, checkServerAvailability]);

  // Função para enviar chave pública para o servidor
  const uploadPublicKeyToServer = useCallback(async (publicKey: string): Promise<boolean> => {
    if (!cryptoProvider) {
      logCrypto(`❌ CryptoProvider não disponível para upload`);
      return false;
    }

    logCrypto(`🌐 Enviando chave pública para o servidor (${userId}):`, publicKey.substring(0, 50) + '...');
    
    try {
      const serverAvailable = await checkServerAvailability();
      if (!serverAvailable) {
        logCrypto(`⚠️ Servidor não disponível para upload de chave de ${userId}`);
        return false;
      }

      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 5000);

      // Payload correto com algorithm
      const payload = {
        userId: userId,
        publicKey: publicKey,
        algorithm: cryptoProvider.getAlgorithmName()
      };

      logCrypto(`📤 Payload de upload:`, {
        userId: payload.userId,
        algorithm: payload.algorithm,
        publicKeyLength: payload.publicKey.length
      });

      const response = await fetch(`${apiBaseUrl}/users/public-key`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'ngrok-skip-browser-warning': 'true',
        },
        body: JSON.stringify(payload),
        signal: controller.signal
      });

      clearTimeout(timeoutId);

      if (!response.ok) {
        const errorText = await response.text();
        logCrypto(`❌ Erro HTTP ${response.status} ao enviar chave:`, errorText);
        return false;
      }

      const responseData = await response.json();
      logCrypto(`✅ Chave pública enviada com sucesso para o servidor (${userId}):`, responseData);
      return true;
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') {
        logCrypto(`⏰ Timeout ao enviar chave pública para ${userId}`);
      } else {
        logCrypto(`❌ Erro ao enviar chave pública para o servidor (${userId}):`, err);
      }
      return false;
    }
  }, [userId, apiBaseUrl, checkServerAvailability, cryptoProvider]);

  // Chave gerada pelo servidor enquanto este usuário estava offline (ainda sem chave):
  // é entregue uma única vez no login e então removida do servidor.
  type ClaimResult =
    | { status: 'claimed'; publicKey: string; privateKey: string }
    | { status: 'none' }
    | { status: 'algorithm-mismatch'; pendingAlgorithm: string };

  const claimServerGeneratedKey = useCallback(async (algorithmName?: string): Promise<ClaimResult> => {
    if (!cryptoProvider) return { status: 'none' };
    try {
      const response = await fetch(`${apiBaseUrl}/users/public-key/${encodeURIComponent(userId)}/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'ngrok-skip-browser-warning': 'true' },
        body: JSON.stringify({ algorithm: algorithmName ?? cryptoProvider.getAlgorithmName() })
      });
      if (response.status === 409) {
        const body = await response.json();
        return { status: 'algorithm-mismatch', pendingAlgorithm: body.pendingAlgorithm };
      }
      if (!response.ok) return { status: 'none' };
      const data = await response.json();
      logCrypto(`📥 Chave gerada pelo servidor recebida para ${userId}`);
      return { status: 'claimed', publicKey: data.publicKey, privateKey: data.privateKey };
    } catch (err) {
      logCrypto(`⚠️ Não foi possível verificar chave pendente no servidor para ${userId}:`, err);
      return { status: 'none' };
    }
  }, [userId, apiBaseUrl, cryptoProvider]);

  // Destinatário sem chave (nunca fez login): o servidor gera uma para ele.
  const provisionPublicKeyOnServer = useCallback(async (targetUserId: string): Promise<RecipientKey | null> => {
    if (!cryptoProvider) return null;
    try {
      const response = await fetch(`${apiBaseUrl}/users/public-key/${encodeURIComponent(targetUserId)}/provision`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'ngrok-skip-browser-warning': 'true' },
        body: JSON.stringify({ algorithm: cryptoProvider.getAlgorithmName() })
      });
      if (!response.ok) {
        logCrypto(`❌ Servidor não gerou chave para ${targetUserId}:`, await response.text());
        return null;
      }
      const data = await response.json();
      logCrypto(`🆕 Chave gerada pelo servidor para ${targetUserId} (usuário ainda sem chave)`);
      return data.publicKey && data.algorithm ? { publicKey: data.publicKey, algorithm: data.algorithm } : null;
    } catch (err) {
      logCrypto(`❌ Erro ao solicitar geração de chave para ${targetUserId}:`, err);
      return null;
    }
  }, [apiBaseUrl, cryptoProvider]);

  // MODIFICADO: Inicializar criptografia como função manual
  const initializeCryptography = useCallback(async () => {
    if (!userId || isInitializing || initializationRef.current || !keyManager || !cryptoProvider) {
      logCrypto(`⏸️ Inicialização cancelada:`, {
        userId: !!userId,
        isInitializing,
        initializationRef: initializationRef.current,
        keyManager: !!keyManager,
        cryptoProvider: !!cryptoProvider
      });
      return;
    }

    logCrypto(`🚀 Inicializando criptografia MANUALMENTE para usuário: ${userId} com algoritmo: ${algorithm}`);
    initializationRef.current = true;
    setIsInitializing(true);
    setError(null);

    try {
      // Mensagens recebidas enquanto este usuário não tinha chave foram cifradas com uma
      // chave gerada pelo servidor: adotá-la antes de gerar/enviar uma chave local.
      const claim = await claimServerGeneratedKey();
      if (claim.status === 'algorithm-mismatch') {
        // A chave pendente é de outra variante: guardá-la só para ler as mensagens que já
        // chegaram e seguir com uma chave do algoritmo escolhido.
        const pending = await claimServerGeneratedKey(claim.pendingAlgorithm);
        if (pending.status === 'claimed') {
          keyManager.archiveKeyPair(userId, pending.publicKey, pending.privateKey, claim.pendingAlgorithm);
          logCrypto(`📥 Chave pendente (${claim.pendingAlgorithm}) guardada para ler mensagens anteriores`);
        }
      }

      let keyPair: KeyPair;
      if (claim.status === 'claimed') {
        keyPair = keyManager.storeKeyPair(userId, claim.publicKey, claim.privateKey);
        logCrypto(`🔑 Chave gerada pelo servidor adotada para ${userId}`);
      } else {
        keyPair = await keyManager.ensureKeyPair(userId);
      }
      setUserKeyPair(keyPair);

      // Log da chave gerada/carregada
      const publicKeyString = cryptoProvider.exportPublicKey(keyPair.publicKey);
      logCrypto(`🔑 Par de chaves carregado para ${userId}:`, publicKeyString.substring(0, 50) + '...');

      // Tentar enviar chave pública para o servidor após inicialização
      // (a chave adotada do servidor já está registrada lá)
      const uploadSuccess = claim.status === 'claimed' || await uploadPublicKeyToServer(publicKeyString);
      if (uploadSuccess) {
        logCrypto(`✅ Chave pública sincronizada com sucesso no servidor`);
      } else {
        logCrypto(`⚠️ Falha ao sincronizar chave pública com o servidor, mas continuando offline`);
      }

      setIsInitialized(true);
      logCrypto(`✅ Criptografia inicializada com sucesso para ${userId} com ${algorithm}`);
      
    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : 'Erro na inicialização da criptografia';
      setError(errorMessage);
      logCrypto(`❌ Erro na inicialização da criptografia para ${userId}:`, err);
    } finally {
      setIsInitializing(false);
      initializationRef.current = false;
    }
  }, [userId, keyManager, cryptoProvider, uploadPublicKeyToServer, claimServerGeneratedKey, isInitializing, algorithm]);

  // Obter chave pública de um usuário (cache + servidor), com o algoritmo dela
  // refresh: busca a chave atual no servidor (o destinatário pode ter trocado de chave ou de
  // algoritmo); o cache só é usado se o servidor não responder.
  const getRecipientPublicKey = useCallback(async (
    recipientUserId: string,
    refresh: boolean = false,
  ): Promise<{ key: Uint8Array; algorithm: string }> => {
    logCrypto(`🔍 Obtendo chave pública para destinatário: ${recipientUserId}`);

    const cached = publicKeysCache.get(recipientUserId);
    if (cached && !refresh) {
      logCrypto(`📦 Chave encontrada no cache para ${recipientUserId}:`, `${cached.key.length} bytes (${cached.algorithm})`);
      return cached;
    }

    let published: RecipientKey | null;
    try {
      published = await fetchPublicKeyFromServer(recipientUserId);
    } catch (err) {
      if (cached) {
        logCrypto(`📦 Servidor sem resposta para ${recipientUserId}; usando chave do cache`);
        return cached;
      }
      throw err;
    }
    // Sem chave publicada (nunca entrou): o servidor gera uma para ele.
    const recipient = published ?? await provisionPublicKeyOnServer(recipientUserId);
    if (!recipient) {
      throw new Error(`Chave pública não encontrada para o usuário: ${recipientUserId}`);
    }
    const provider = CryptoProviderFactory.createProviderByName(recipient.algorithm);
    if (!provider) {
      throw new Error(`Algoritmo da chave de ${recipientUserId} não suportado: ${recipient.algorithm}`);
    }

    const entry = { key: provider.importPublicKey(recipient.publicKey), algorithm: recipient.algorithm };
    publicKeysCache.set(recipientUserId, entry);
    logCrypto(`✅ Chave importada e armazenada no cache para ${recipientUserId}:`, `${entry.key.length} bytes (${entry.algorithm})`);
    return entry;
  }, [fetchPublicKeyFromServer, provisionPublicKeyOnServer]);

  // Pré-carregar chave do destinatário (otimização)
  const preloadRecipientKey = useCallback(async (recipientUserId: string): Promise<boolean> => {
    logCrypto(`⚡ Pré-carregando chave para destinatário: ${recipientUserId}`);
    
    try {
      // Se já está no cache, não precisa fazer nada
      if (publicKeysCache.has(recipientUserId)) {
        logCrypto(`✅ Chave já está em cache para ${recipientUserId}`);
        return true;
      }

      await getRecipientPublicKey(recipientUserId);
      logCrypto(`✅ Chave pré-carregada com sucesso para ${recipientUserId}`);
      return true;
    } catch (err) {
      logCrypto(`❌ Falha ao pré-carregar chave para ${recipientUserId}:`, err);
      return false;
    }
  }, [getRecipientPublicKey]);

  // Encriptar mensagem (com busca automática de chave pública)
  const encryptMessage = useCallback(async (message: string, recipientUserId: string): Promise<EncryptedMessage> => {
    logCrypto(`🔒 Iniciando criptografia de mensagem para: ${recipientUserId}`);
    
    if (!isInitialized || !userKeyPair || !cryptoProvider) {
      throw new Error('Criptografia não inicializada');
    }

    try {
      // A mensagem é trancada com o algoritmo da chave do destinatário, qualquer que seja o seu.
      const recipient = await getRecipientPublicKey(recipientUserId, true);
      const provider = CryptoProviderFactory.createProviderByName(recipient.algorithm) ?? cryptoProvider;
      const encryptedMessage = await provider.encrypt(message, recipient.key);
      
      logCrypto(`✅ Mensagem criptografada com sucesso para ${recipientUserId}`, {
        originalLength: message.length,
        encryptedSize: JSON.stringify(encryptedMessage).length
      });
      
      return encryptedMessage;
    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : 'Erro na criptografia';
      logCrypto(`❌ Falha ao criptografar mensagem para ${recipientUserId}:`, err);
      throw new Error(`Falha ao criptografar mensagem: ${errorMessage}`);
    }
  }, [isInitialized, userKeyPair, cryptoProvider, getRecipientPublicKey]);

  // Descriptografar mensagem
  const decryptMessage = useCallback(async (encryptedMessage: EncryptedMessage): Promise<string> => {
    logCrypto(`🔓 Iniciando descriptografia de mensagem`);
    
    if (!isInitialized || !userKeyPair || !cryptoProvider) {
      throw new Error('Criptografia não inicializada');
    }

    try {
      // Mensagens chegam trancadas com a chave que era a sua no momento do envio: tenta a
      // atual e as anteriores (chaveiro) do mesmo algoritmo da mensagem.
      const candidates = (keyManager?.getDecryptionKeys(userId) ?? [])
        .filter((k) => !encryptedMessage.algorithm || k.algorithm === encryptedMessage.algorithm);
      let lastError: unknown = null;
      for (const candidate of candidates) {
        const provider = CryptoProviderFactory.createProviderByName(candidate.algorithm);
        if (!provider) continue;
        try {
          const decrypted = await provider.decrypt(encryptedMessage, provider.importPrivateKey(candidate.privateKey));
          logCrypto(`✅ Mensagem descriptografada com sucesso (${candidate.algorithm})`);
          return decrypted;
        } catch (err) {
          lastError = err;
        }
      }
      if (candidates.length > 0) {
        throw lastError ?? new Error('Nenhuma chave deste navegador abre esta mensagem');
      }

      const decryptedMessage = await cryptoProvider.decrypt(encryptedMessage, userKeyPair.privateKey);
      logCrypto(`✅ Mensagem descriptografada com sucesso`, {
        encryptedSize: JSON.stringify(encryptedMessage).length,
        decryptedLength: decryptedMessage.length
      });
      return decryptedMessage;
    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : 'Erro na descriptografia';
      logCrypto(`❌ Falha ao descriptografar mensagem:`, err);
      throw new Error(`Falha ao descriptografar mensagem: ${errorMessage}`);
    }
  }, [isInitialized, userKeyPair, cryptoProvider, keyManager, userId]);

  // Obter chave pública do usuário atual
  const getPublicKey = useCallback((): string | null => {
    if (!userKeyPair || !cryptoProvider) {
      logCrypto(`❌ Tentativa de obter chave pública, mas não há par de chaves ou crypto provider`);
      return null;
    }
    
    try {
      const publicKey = cryptoProvider.exportPublicKey(userKeyPair.publicKey);
      logCrypto(`📋 Chave pública obtida:`, publicKey.substring(0, 50) + '...');
      return publicKey;
    } catch (err) {
      logCrypto(`❌ Erro ao exportar chave pública:`, err);
      return null;
    }
  }, [userKeyPair, cryptoProvider]);

  // Trocar chaves públicas (método manual para casos específicos)
  const exchangePublicKeys = useCallback((recipientUserId: string, recipientPublicKey: string) => {
    if (!cryptoProvider) {
      throw new Error('CryptoProvider não inicializado');
    }

    logCrypto(`🔄 Trocando chave pública manualmente para: ${recipientUserId}`);
    
    try {
      const publicKeyBytes = cryptoProvider.importPublicKey(recipientPublicKey);
      publicKeysCache.set(recipientUserId, { key: publicKeyBytes, algorithm: cryptoProvider.getAlgorithmName() });
      
      logCrypto(`✅ Chave pública armazenada manualmente para ${recipientUserId}:`, publicKeyBytes.length + ' bytes');
    } catch (err) {
      logCrypto(`❌ Erro ao importar chave pública para ${recipientUserId}:`, err);
      throw new Error('Chave pública inválida');
    }
  }, [cryptoProvider]);

  // Obter lista de chaves em cache
  const getCachedKeys = useCallback((): string[] => {
    return Array.from(publicKeysCache.keys());
  }, []);

  // Regenerar chaves
  const regenerateKeys = useCallback(async () => {
    if (!userId || isInitializing || !keyManager || !cryptoProvider) return;

    logCrypto(`🔄 Regenerando chaves para usuário: ${userId}`);
    setIsInitializing(true);
    setError(null);

    try {
      keyManager.clearKeys(userId);
      const newKeyPair = await keyManager.generateAndStoreKeyPair(userId);
      setUserKeyPair(newKeyPair);

      // Log da nova chave
      const publicKeyString = cryptoProvider.exportPublicKey(newKeyPair.publicKey);
      logCrypto(`🔑 Novas chaves geradas para ${userId}:`, publicKeyString.substring(0, 50) + '...');

      // Enviar nova chave pública para o servidor
      const uploadSuccess = await uploadPublicKeyToServer(publicKeyString);
      if (uploadSuccess) {
        logCrypto(`✅ Nova chave pública sincronizada com sucesso no servidor`);
      } else {
        logCrypto(`⚠️ Falha ao sincronizar nova chave pública com o servidor`);
      }

      logCrypto(`✅ Chaves regeneradas com sucesso para ${userId}`);
    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : 'Erro ao regenerar chaves';
      setError(errorMessage);
      logCrypto(`❌ Erro ao regenerar chaves para ${userId}:`, err);
      throw new Error(errorMessage);
    } finally {
      setIsInitializing(false);
    }
  }, [userId, keyManager, cryptoProvider, uploadPublicKeyToServer, isInitializing]);

  // Limpar chaves
  const clearKeys = useCallback(() => {
    if (!userId || !keyManager) return;

    logCrypto(`🗑️ Limpando chaves para usuário: ${userId}`);
    
    keyManager.clearKeys(userId);
    setUserKeyPair(null);
    setIsInitialized(false);
    publicKeysCache.clear();
    initializationRef.current = false;
    
    logCrypto(`✅ Chaves limpas para ${userId}`);
  }, [userId, keyManager]);

  // Logout: envia o par de chaves ao servidor (devolvido no próximo login, em qualquer
  // dispositivo, via /claim) e só então apaga a cópia local. Se o servidor não confirmar,
  // a chave fica neste navegador para que nenhuma mensagem se torne ilegível.
  const escrowAndClearKeys = useCallback(async (): Promise<boolean> => {
    if (!userId || !keyManager) return false;

    const stored = keyManager.getStoredKeyRecord(userId);
    let escrowed = false;
    if (stored) {
      try {
        const response = await fetch(`${apiBaseUrl}/users/public-key/${encodeURIComponent(userId)}/escrow`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'ngrok-skip-browser-warning': 'true' },
          body: JSON.stringify({ publicKey: stored.publicKey, privateKey: stored.privateKey, algorithm: stored.algorithm })
        });
        escrowed = response.ok;
        if (!escrowed) {
          logCrypto(`⚠️ Servidor recusou guardar a chave de ${userId}:`, await response.text());
        }
      } catch (err) {
        logCrypto(`⚠️ Falha ao enviar chave de ${userId} ao servidor no logout:`, err);
      }
    }

    if (escrowed) {
      keyManager.clearKeys(userId, false);
      logCrypto(`🔐 Chave de ${userId} guardada no servidor e removida deste navegador`);
    } else if (stored) {
      logCrypto(`⚠️ Chave de ${userId} mantida neste navegador (não foi guardada no servidor)`);
    }

    setUserKeyPair(null);
    setIsInitialized(false);
    publicKeysCache.clear();
    initializationRef.current = false;
    return escrowed;
  }, [userId, keyManager, apiBaseUrl]);

  // REMOVIDO: useEffect automático - agora só inicializa manualmente
  useEffect(() => {
    if (userId && initializeImmediately && !isInitialized && !isInitializing) {
      logCrypto(`🎯 useEffect automático: Inicializando para ${userId}`);
      initializeCryptography();
    }
  }, [userId, initializeImmediately, isInitialized, isInitializing, initializeCryptography]);

  // Cleanup effect separado
  useEffect(() => {
    return () => {
      if (userId) {
        logCrypto(`🧹 Cleanup: Limpando estado para ${userId}`);
        initializationRef.current = false;
      }
    };
  }, [userId]);

  return {
    isInitialized,
    isInitializing,
    error,
    encryptMessage,
    decryptMessage,
    getPublicKey,
    exchangePublicKeys,
    fetchPublicKeyFromServer,
    uploadPublicKeyToServer,
    regenerateKeys,
    clearKeys,
    escrowAndClearKeys,
    preloadRecipientKey,
    getCachedKeys,
    debugKeys,
    initializeCryptography, // NOVO: função manual
  };
};