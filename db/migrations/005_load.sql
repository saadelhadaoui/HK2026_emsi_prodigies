-- Partie 6 : moins de CPU dans la base sous charge.
-- L'objet en attente de réplication (~300 Ko par lot) domine le WAL : compression lz4, rapide à l'écriture
-- comme aux trois relectures (une par nœud).
ALTER TABLE archive_outbox ALTER COLUMN object SET COMPRESSION lz4, ALTER COLUMN manifest SET COMPRESSION lz4;
-- custody est mise à jour par la réplication et le vérificateur : de la place libre dans chaque page permet des
-- mises à jour HOT, sans toucher aux quatre index uniques.
ALTER TABLE custody SET (fillfactor = 80);
