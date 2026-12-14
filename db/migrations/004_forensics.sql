-- Partie 5 : recherche forensique (réponse en moins de 2 s) et preuve d'effacement.
-- Index hash : petits et bon marché à l'insertion ; la recherche ne fait que des égalités.
CREATE INDEX IF NOT EXISTS events_dst_ip    ON events USING hash (dst_ip_pseudo);
CREATE INDEX IF NOT EXISTS events_leaf_hash ON events USING hash (leaf_hash);
CREATE INDEX IF NOT EXISTS audit_log_case   ON audit_log (case_id, at) WHERE action = 'forensic_search';

-- Référence de la clé détruite : SHA-256 de la clé emballée, gardé comme preuve sans rien de personnel.
ALTER TABLE subject_keys ADD COLUMN IF NOT EXISTS destroyed_key_ref text;
