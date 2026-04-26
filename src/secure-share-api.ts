/**
 * Supabase API for Secure Share
 * Supports TTL selection and optional passphrase salt storage.
 */

import { supabase } from './supabase';

export type TTLOption = '30m' | '1h' | '24h' | '3d' | '7d';

const TTL_HOURS: Record<TTLOption, number> = {
  '30m': 0.5,
  '1h': 1,
  '24h': 24,
  '3d': 72,
  '7d': 168,
};

const TTL_LABELS: Record<TTLOption, string> = {
  '30m': '30 minutes',
  '1h': '1 hour',
  '24h': '24 hours',
  '3d': '3 days',
  '7d': '7 days',
};

export function getTTLLabel(ttl: TTLOption): string {
  return TTL_LABELS[ttl];
}

export async function createMessage(
  ciphertext: string,
  iv: string,
  ttl: TTLOption = '24h',
  salt?: string
): Promise<string> {
  const hours = TTL_HOURS[ttl];
  const expiresAt = new Date(Date.now() + hours * 60 * 60 * 1000).toISOString();

  const row: Record<string, string> = { ciphertext, iv, expires_at: expiresAt };
  if (salt) row.salt = salt;

  const { data, error } = await supabase
    .from('burn_messages')
    .insert(row)
    .select('id')
    .single();

  if (error) {
    throw new Error(`Failed to create message: ${error.message}`);
  }

  return data.id;
}

export async function readAndBurn(
  messageId: string
): Promise<{ ciphertext: string; iv: string; salt?: string } | null> {
  const { data, error } = await supabase.rpc('burn_read_message', {
    msg_id: messageId,
  });

  if (error) {
    throw new Error(`Failed to read message: ${error.message}`);
  }

  if (!data || data.length === 0) {
    return null;
  }

  return {
    ciphertext: data[0].ciphertext,
    iv: data[0].iv,
    salt: data[0].salt || undefined,
  };
}

export async function messageExists(messageId: string): Promise<boolean> {
  const { count, error } = await supabase
    .from('burn_messages')
    .select('id', { count: 'exact', head: true })
    .eq('id', messageId);

  if (error) return false;
  return (count ?? 0) > 0;
}
