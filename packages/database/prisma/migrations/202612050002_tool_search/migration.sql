-- Forward-only addition. Existing migration digests remain unchanged.
ALTER TABLE tools ADD COLUMN search_document tsvector GENERATED ALWAYS AS (
  to_tsvector('simple', slug || ' ' || title || ' ' || description)
) STORED;
CREATE INDEX tools_search ON tools USING gin(search_document);
CREATE INDEX tools_title_trgm ON tools USING gin(title gin_trgm_ops);
