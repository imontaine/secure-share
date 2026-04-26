-- ============================================================================
-- Burn Message — Supabase Migration
-- Creates the burn_messages table, RPC function, and RLS policies
-- ============================================================================

-- Enable UUID extension (usually enabled by default in Supabase)
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ─── Table ────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS burn_messages (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  ciphertext  TEXT NOT NULL,               -- AES-GCM encrypted message (base64)
  iv          TEXT NOT NULL,               -- Initialization vector (base64)
  created_at  TIMESTAMPTZ DEFAULT now(),
  expires_at  TIMESTAMPTZ DEFAULT (now() + INTERVAL '24 hours')
);

-- Index for cleanup job (expired messages)
CREATE INDEX IF NOT EXISTS idx_burn_messages_expires_at
  ON burn_messages (expires_at);

-- ─── RLS Policies ─────────────────────────────────────────────────────────────
ALTER TABLE burn_messages ENABLE ROW LEVEL SECURITY;

-- Allow anonymous users to INSERT new messages
CREATE POLICY "anon_can_insert"
  ON burn_messages
  FOR INSERT
  TO anon
  WITH CHECK (true);

-- No direct SELECT, UPDATE, or DELETE — all reads go through the RPC function
-- This ensures the atomic read-and-delete behavior

-- ─── RPC: Atomic Read and Burn ────────────────────────────────────────────────
-- Returns the ciphertext and IV for a message, then immediately deletes it.
-- If the message doesn't exist (already burned or never existed), returns NULL.
CREATE OR REPLACE FUNCTION burn_read_message(msg_id UUID)
RETURNS TABLE (ciphertext TEXT, iv TEXT)
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  _ciphertext TEXT;
  _iv TEXT;
BEGIN
  -- Atomic: SELECT + DELETE in one transaction
  DELETE FROM burn_messages
    WHERE id = msg_id
      AND expires_at > now()
    RETURNING burn_messages.ciphertext, burn_messages.iv
    INTO _ciphertext, _iv;

  -- Return the data (will be empty if message was already burned or expired)
  IF _ciphertext IS NOT NULL THEN
    ciphertext := _ciphertext;
    iv := _iv;
    RETURN NEXT;
  END IF;

  RETURN;
END;
$$;

-- Grant execute permission to anonymous users
GRANT EXECUTE ON FUNCTION burn_read_message(UUID) TO anon;

-- ─── Cleanup: Delete expired unread messages ──────────────────────────────────
-- Run this via Supabase pg_cron or a scheduled Edge Function:
--
--   SELECT cron.schedule(
--     'cleanup-expired-burn-messages',
--     '*/15 * * * *',  -- every 15 minutes
--     $$DELETE FROM burn_messages WHERE expires_at < now()$$
--   );
