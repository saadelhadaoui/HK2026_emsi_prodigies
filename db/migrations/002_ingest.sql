-- Partie 2 : contrôle 7 (rejeu). Un batch_id est réservé ici dans la transaction qui enregistre le lot :
-- la clé primaire bloque un second envoi simultané, et un enregistrement raté libère le batch_id.
CREATE TABLE IF NOT EXISTS accepted_batches (
    batch_id    uuid        PRIMARY KEY,
    accepted_at timestamptz NOT NULL DEFAULT now()
);
