/**
 * Copy of what this user sent, kept in this browser. Each message is locked only for its
 * recipient, so the sender can't decrypt it later; this copy keeps their own history readable.
 */
const storageKey = (user: string) => `sent_messages_${user}`;

const readAll = (user: string): Record<string, string> => {
  try {
    return JSON.parse(localStorage.getItem(storageKey(user)) ?? '{}') as Record<string, string>;
  } catch {
    return {};
  }
};

export const rememberSentMessage = (user: string, id: number, content: string): void => {
  const all = readAll(user);
  all[String(id)] = content;
  localStorage.setItem(storageKey(user), JSON.stringify(all));
};

export const sentMessageCopy = (user: string, id: number): string | undefined => readAll(user)[String(id)];

/** 'userB@gmail.com' → 'User B' (the demo users); other names are shown as they are. */
export const displayName = (username: string): string => {
  const demo = username.match(/^user([a-z])@/i);
  return demo ? `User ${demo[1].toUpperCase()}` : username;
};

/** Shown in place of your own message when this browser has no copy of it. */
export const sentElsewhereNote = (receiver: string): string =>
  `🔒 Enviada com criptografia — só ${displayName(receiver)} consegue ler`;
