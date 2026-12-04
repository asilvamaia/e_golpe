export async function localPasswordHash(password: string): Promise<string> {
  // SHA-1 is mandated by the range protocol; it is not password storage.
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error("A verificação privada requer um navegador atualizado e uma conexão HTTPS.");
  const bytes = new TextEncoder().encode(password);
  try {
    const digest = await subtle.digest("SHA-1", bytes);
    return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
  } finally {
    bytes.fill(0);
  }
}

export function comparePasswordSuffix(response: unknown, suffix: string): boolean {
  if (!response || typeof response !== "object" ||
    !("status" in response) || response.status !== "success" ||
    !("suffixes" in response) || typeof response.suffixes !== "string" || response.suffixes.length > 1050000) {
    throw new Error("A base de vazamentos não pôde ser consultada. Tente novamente mais tarde.");
  }
  const lines = response.suffixes.trim().split(/\r?\n/);
  let matched = false;
  for (const line of lines) {
    const match = /^([0-9A-F]{35}):([0-9]+)$/.exec(line);
    if (!match) throw new Error("A base de vazamentos retornou uma resposta inválida.");
    if (match[1] === suffix && /[1-9]/.test(match[2])) matched = true;
  }
  return matched;
}
