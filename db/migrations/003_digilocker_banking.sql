ALTER TABLE user_profiles ADD COLUMN IF NOT EXISTS bank_name TEXT;
ALTER TABLE user_profiles ADD COLUMN IF NOT EXISTS branch_name TEXT;
ALTER TABLE user_profiles ADD COLUMN IF NOT EXISTS banking_verified BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE user_profiles ADD COLUMN IF NOT EXISTS penny_drop_ref TEXT;
ALTER TABLE user_profiles ADD COLUMN IF NOT EXISTS name_match_score INTEGER;
ALTER TABLE user_profiles ADD COLUMN IF NOT EXISTS digilocker_verified BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE user_profiles ADD COLUMN IF NOT EXISTS digilocker_name TEXT;
ALTER TABLE user_profiles ADD COLUMN IF NOT EXISTS digilocker_docs JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE user_profiles ADD COLUMN IF NOT EXISTS digilocker_verified_at TIMESTAMPTZ;
