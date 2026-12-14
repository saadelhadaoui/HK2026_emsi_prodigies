-- Partie 3 : file de réplication persistante vers N1, N2, N3.
-- L'objet archivé (déjà nettoyé et chiffré par sujet) et son manifeste attendent ici jusqu'à leur
-- copie sur les trois nœuds ; une ligne de replication_queue par nœud restant.
CREATE TABLE IF NOT EXISTS archive_outbox (
    batch_id      uuid        PRIMARY KEY,
    object        bytea       NOT NULL,
    object_sha256 text        NOT NULL,
    manifest      bytea       NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS replication_queue (
    batch_id        uuid        NOT NULL,
    node            text        NOT NULL,   -- n1 | n2 | n3
    enqueued_at     timestamptz NOT NULL DEFAULT now(),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    attempts        integer     NOT NULL DEFAULT 0,
    last_error      text,                   -- nom de l'exception, jamais de contenu
    PRIMARY KEY (batch_id, node)
);
CREATE INDEX IF NOT EXISTS replication_queue_due ON replication_queue (node, next_attempt_at, enqueued_at);
