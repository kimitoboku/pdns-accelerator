-- Optional P4 suffix-index migration for the official PowerDNS gmysql schema.
-- The generated column is invisible to PowerDNS SQL statements, and the index
-- lets the handler answer descendant/ENT checks without scanning domain_id.
ALTER TABLE records
  ADD COLUMN name_reversed VARCHAR(255)
    GENERATED ALWAYS AS (REVERSE(name)) STORED,
  ADD INDEX domain_id_name_reversed (domain_id, name_reversed);
